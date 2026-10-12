// SPDX-License-Identifier: Apache-2.0
//! PQ-Link handshake compute (S6-A4b): pure functions, a mirror of
//! classical [`crate::link_initiator`] / [`crate::handlers::
//! handle_incoming_link_request`], but the session key is hybrid X25519+ML-KEM-1024.
//!
//! Pure mapping onto pqxdh (advisor checkpoint S6-A): LR fields
//! `(initiator_x25519_pub, initiator_mlkem_ek)` = `pqxdh::InitiatorBundle`;
//! LP fields `(responder_x25519_pub, responder_mlkem_ct)` =
//! `pqxdh::ResponderResponse`. X25519 is NOT duplicated here; it lives inside pqxdh
//! (the hybrid's `X25519_ss` is the DH of these same ephemerals).
//!
//! Session key (advisor R3/R4): `pqxdh` yields a 32B hybrid secret under
//! transcript-context `link_handshake_context(link_id, suite_tag, lr_wire)`
//! (cryptographic binding of the KEM exchange to THIS Link); HKDF expands the 32B to 64B
//! base for the existing [`crate::link_state::LinkSession::derived_key`]. The CT is authenticated
//! by the Ed25519 signature of LP over `signed_data_for_proof_pq` (integrity of the PQ half
//! (link_id does NOT cover it).
//!
//! Async wiring (fragmentation A1 + guard A2 + cookie round-trip + dispatch
//! + suite-tag cutover) is A4c; here there is only the crypto compute.
//!
//! # ⚠️ This module is NOT on the automatic path (`PKT-F4`, decision 2026-07-31)
//!
//! The only sender of [`crate::events::NodeCommand::InitiatePqLink`] is
//! a test; the automatic path (secure-establish, bundle fetch) builds
//! the classical [`crate::link_initiator::build_direct_link_request`]. So
//! **the live handshake today is authenticated classically** (Ed25519 signature
//! of LP + Ed25519 in the MLS identity binding), and ML-DSA-65 is checked only on
//! STATIC data: the card and the PQ bundle. The code here is implemented, covered by tests, and
//! kept on purpose; see `docs/memo-pq-link-unwired.md` (wiring cost:
//! handshake ×33 in bytes, a change to the wire format of pre-auth fragments).
//!
//! A caveat without which the wording becomes false again: opt-in PQ-Link is
//! **not a security mode**. While the classical path is enabled, an active
//! adversary simply runs the exchange over it; the value appears only when
//! PQ-Link becomes mandatory and fail-closed.

use min_crypto::suite::SUITE_TAG_XCHACHA_PQ_HYBRID;
use min_identity::ADDRESS_LEN;
use min_identity::{mldsa_verify, PrivateIdentity, PublicIdentity, ML_DSA_65_PUB_LEN};
use min_packet::link::{
    blind_restore_fingerprint, compute_link_id, signalling_bytes, signed_data_for_proof_pq,
    LinkProof, LinkRequest, RNS_MTU, SIGNALLING_MODE,
};
use min_packet::LINK_ID_LEN;
use min_ratchet::pqxdh::{
    initiator_finish, initiator_start, link_handshake_context, responder_complete, InitiatorBundle,
    InitiatorEphemeral, ResponderResponse,
};
use rand::Rng;
use zeroize::Zeroizing;

/// Pending initiated PQ-Link: waiting for the PQ-`LRPROOF` (`link_id` match).
pub struct PqPendingLink {
    /// `compute_link_id(lr)`: the expected id.
    pub expected_link_id: [u8; 16],
    /// the initiator's pqxdh ephemeral (X25519 private key + ML-KEM dk); `finish`
    /// consumes it by value.
    pub ephemeral: InitiatorEphemeral,
    /// The peer's long-term 64B public key (x25519‖ed25519), used to verify
    /// the Ed25519 LP signature.
    pub responder_long_term_pub: [u8; 64],
    /// S8c-6: the peer's bound ML-DSA-65 public key (1952B), embedded in its dest_hash via
    /// the S8c binding; the initiator takes it from LOCAL data, not from LP.
    /// `Some(_)` ⇒ `finish_pq_link` MUST verify the ML-DSA signature of LP against
    /// this key (fail-closed: no valid PQ signature means no session); `None`
    /// ⇒ classical-only verify (pre-bind/test mode; a downgrade is impossible,
    /// since the decision is local, on trusted data, and cannot be attacked from the wire).
    ///
    /// **There is NO resolution from the path table today** (`PKT-F4`): the only party that
    /// fills this field is a test, so in real runs it is always
    /// `None`, and the ML-DSA verify branch in `finish_pq_link` never executes. The earlier
    /// wording "resolved by the initiator from the path table/announce" described
    /// intent, not code.
    pub responder_mldsa_pub: Option<Box<[u8; ML_DSA_65_PUB_LEN]>>,
    /// Whom we initiate to.
    pub dest_hash: [u8; ADDRESS_LEN],
    /// Byte-exact wire image of our LR, for the transcript context on finish
    /// (both sides hash the identical LR wire).
    pub lr_wire: Vec<u8>,
}

/// Result of [`build_pq_link_request`].
pub struct BuiltPqLinkRequest {
    /// The PQ `LinkRequest` to send.
    pub lr: LinkRequest,
    /// What the initiator keeps to finish the handshake when the LP arrives.
    pub pending: PqPendingLink,
}

/// Expand the 32B hybrid pqxdh secret into a 64B Link session base (HKDF-SHA256).
/// 64B is needed for the existing `LinkSession::derived_key: [u8; 64]`; from the base
/// the S4 layer derives the 32B XChaCha key.
fn pq_session_base(hybrid: &[u8; 32]) -> Zeroizing<[u8; 64]> {
    let v = Zeroizing::new(min_crypto::hkdf_kdf::derive(
        hybrid,
        None,
        b"min-link-pq-base-v1",
        64,
    ));
    let mut base = Zeroizing::new([0u8; 64]);
    base.copy_from_slice(&v);
    base
}

/// Initiator, steps 1-2: pqxdh ephemeral + PQ-`LinkRequest` to `dest_hash`.
/// `initiator_x25519_pub` = pqxdh-bundle X25519; `initiator_ed25519_pub` =
/// an independent ephemeral (only for link_id binding; the initiator does not sign with it).
pub fn build_pq_link_request(
    dest_hash: [u8; ADDRESS_LEN],
    responder_long_term_pub: [u8; 64],
    responder_mldsa_pub: Option<Box<[u8; ML_DSA_65_PUB_LEN]>>,
) -> BuiltPqLinkRequest {
    let (ephemeral, bundle) = initiator_start();
    // Ephemeral Ed25519 for the initiator_ed25519_pub field (link_id binding).
    let ed_eph = PrivateIdentity::generate();
    let initiator_ed25519_pub = ed_eph.public().sign_pub_bytes();

    let lr = LinkRequest {
        destination_hash: dest_hash,
        hops: 0,
        initiator_x25519_pub: bundle.x25519_pub,
        initiator_ed25519_pub,
        signalling: Some(signalling_bytes(RNS_MTU, SIGNALLING_MODE)),
        restore_marker: None,
        initiator_mlkem_ek: Some(Box::new(bundle.mlkem_ek)),
    };
    let expected_link_id = compute_link_id(&lr);
    let lr_wire = lr.to_bytes();
    BuiltPqLinkRequest {
        lr,
        pending: PqPendingLink {
            expected_link_id,
            ephemeral,
            responder_long_term_pub,
            responder_mldsa_pub,
            dest_hash,
            lr_wire,
        },
    }
}

/// S6-A4c restore leg (P2-1/R6): a variant of [`build_pq_link_request`] with
/// a persisted-state `restore_marker`: it carries BOTH a fresh ML-KEM EK AND the marker
/// for MLS resume without a BUNDLE. A restore PQ-Link is a fresh X25519+ML-KEM
/// handshake (P0-A invariant: never reattach the old key) + the marker as
/// post-LP semantics (not a trust anchor; does not contribute to link_id, mirror
/// classical). The responder reassembles it as a regular PQ-LR; the marker is resolved
/// by the same `resolve_restore_marker` path after the session is established.
pub fn build_pq_restore_link_request(
    dest_hash: [u8; ADDRESS_LEN],
    responder_long_term_pub: [u8; 64],
    responder_mldsa_pub: Option<Box<[u8; ML_DSA_65_PUB_LEN]>>,
    fingerprint: min_ratchet::StateFingerprint,
) -> BuiltPqLinkRequest {
    let (ephemeral, bundle) = initiator_start();
    let ed_eph = PrivateIdentity::generate();
    let initiator_ed25519_pub = ed_eph.public().sign_pub_bytes();

    // RESTORE-MARKER-UNLINKABLE (wave 4 arm N): a fresh salt on every
    // call, mirroring classical `link_initiator::build_restore_link_request`.
    let mut salt = [0u8; 16];
    rand::rng().fill_bytes(&mut salt);
    let blinded = blind_restore_fingerprint(&fingerprint.fingerprint, &salt);

    let lr = LinkRequest {
        destination_hash: dest_hash,
        hops: 0,
        initiator_x25519_pub: bundle.x25519_pub,
        initiator_ed25519_pub,
        signalling: Some(signalling_bytes(RNS_MTU, SIGNALLING_MODE)),
        restore_marker: Some(min_packet::link::RestoreMarker {
            epoch: fingerprint.epoch,
            salt,
            blinded,
        }),
        initiator_mlkem_ek: Some(Box::new(bundle.mlkem_ek)),
    };
    let expected_link_id = compute_link_id(&lr);
    let lr_wire = lr.to_bytes();
    BuiltPqLinkRequest {
        lr,
        pending: PqPendingLink {
            expected_link_id,
            ephemeral,
            responder_long_term_pub,
            responder_mldsa_pub,
            dest_hash,
            lr_wire,
        },
    }
}

/// Responder: from the PQ-LR, build the PQ-LP (CT + signature over the CT) and derive the 64B
/// Link session base. `None` means the LR has no ML-KEM EK (PQ-incapable, fail-closed)
/// or the KEM decode failed. The caller checks addressing/registry (A4c).
pub fn respond_pq_link(
    lr: &LinkRequest,
    me: &PrivateIdentity,
) -> Option<(LinkProof, Zeroizing<[u8; 64]>)> {
    let ek = lr.initiator_mlkem_ek.as_ref()?; // fail-closed: no PQ means no Link
    let link_id = compute_link_id(lr);
    let bundle = InitiatorBundle {
        x25519_pub: lr.initiator_x25519_pub,
        mlkem_ek: **ek,
    };
    let context = link_handshake_context(&link_id, SUITE_TAG_XCHACHA_PQ_HYBRID, &lr.to_bytes());
    let (hybrid, response) = responder_complete(&bundle, &context).ok()?;
    let base = pq_session_base(&hybrid);

    let my_long_term_ed25519_pub = me.public().sign_pub_bytes();
    let signalling = signalling_bytes(RNS_MTU, SIGNALLING_MODE);
    let signed = signed_data_for_proof_pq(
        &link_id,
        &response.x25519_pub,
        &my_long_term_ed25519_pub,
        Some(&signalling),
        &response.mlkem_ct,
    );
    let signature = me.sign(&signed);
    // S8c-6: ML-DSA-65 signature over the same transcript. The responder's address
    // is embedded in its ML-DSA pub (S8c) ⇒ the initiator verifies it against the bound
    // key. Ed25519 alone would be PQ theatre: a quantum forgery would replace the Link.
    let mldsa_signature = me.mldsa_sign(&signed);
    let lp = LinkProof {
        link_id,
        hops: 0,
        signature,
        responder_x25519_pub: response.x25519_pub,
        signalling: Some(signalling),
        responder_mlkem_ct: Some(Box::new(response.mlkem_ct)),
        responder_mldsa_sig: Some(Box::new(mldsa_signature)),
    };
    Some((lp, base))
}

/// Initiator, steps 4-5: verify the PQ-LP signature (over the CT) + `initiator_finish` →
/// 64B Link session base. `None` means a foreign link_id / no CT / no signalling /
/// invalid signature / KEM decap failed. Consumes `pending` (moves the pqxdh ephemeral).
pub fn finish_pq_link(pending: PqPendingLink, lp: &LinkProof) -> Option<Zeroizing<[u8; 64]>> {
    if lp.link_id != pending.expected_link_id {
        return None;
    }
    let signalling = lp.signalling?;
    let ct = lp.responder_mlkem_ct.as_ref()?; // fail-closed: PQ-LP must carry the CT
    let responder_pub = PublicIdentity::from_bytes(&pending.responder_long_term_pub).ok()?;
    let signed = signed_data_for_proof_pq(
        &pending.expected_link_id,
        &lp.responder_x25519_pub,
        &responder_pub.sign_pub_bytes(),
        Some(&signalling),
        ct,
    );
    if !responder_pub.verify(&signed, &lp.signature) {
        return None;
    }
    // S8c-6 / `PQLINK-MLDSA-CHECK-CONDITIONAL`: the ML-DSA signature of LP is mandatory
    // just like `signalling` and the CT above; the check sits on `?`, not under
    // `if let`. It was conditional in exactly the direction that lowers the class:
    // if we do not know the peer's ML-DSA key ⇒ the Link opens on ONE Ed25519, whereas
    // a hybrid by definition requires both halves, and in this project the PQ hybrid
    // is the baseline, not an option. Verification runs against the BOUND key (path table /
    // announce, embedded in dest_hash via S8c), NOT against the key in LP itself ⇒
    // a quantum forgery of Ed25519 without the ML-DSA secret of the bound address does not
    // pass (anti-PQ theatre).
    let mldsa_pub = pending.responder_mldsa_pub.as_ref()?;
    let mldsa_sig = lp.responder_mldsa_sig.as_ref()?;
    if !mldsa_verify(mldsa_pub, &signed, mldsa_sig) {
        return None;
    }
    let response = ResponderResponse {
        x25519_pub: lp.responder_x25519_pub,
        mlkem_ct: **ct,
    };
    let context = link_handshake_context(
        &pending.expected_link_id,
        SUITE_TAG_XCHACHA_PQ_HYBRID,
        &pending.lr_wire,
    );
    let hybrid = initiator_finish(pending.ephemeral, &response, &context).ok()?;
    Some(pq_session_base(&hybrid))
}

// ─────────────────────────────────────────────────────────────────────────
// S6-A4c: async node-loop glue. The pure (sync) helpers; node.rs does
// only I/O (transport.broadcast/send_to). The pre-Link handshake state
// (guard + cookie secret + pending tables) is kept in [`PqLinkState`].
// ─────────────────────────────────────────────────────────────────────────

use std::time::Instant;

use min_packet::link::{compute_link_id as compute_lr_id, RNS_MTU as LINK_RNS_MTU};
use min_transport::preauth_frag::{peek_hs_id, HandshakeId, PreauthFragmenter};
use min_transport::preauth_guard::{GuardOutcome, PreauthGuard};
use min_transport::transport::TransportAddr;
use min_transport::PREAUTH_FRAG_MARKER;

/// The fragmentation MTU of the pre-Link handshake on the wire. We take the RNS-MTU (the worst
/// for TCP/UDP is large, but splitting is correct: the BLE transport below cuts into
/// GATT chunks itself, so double fragmentation is safe: the outer layer is the generic codec,
/// the inner one is the BLE codec).
const PREAUTH_FRAG_MTU: usize = LINK_RNS_MTU as usize;

/// `PQLINK-RESPOND-AMPLIFIES-TO-UNAUTHENTICATED-SOURCE`: the window in which
/// the pre-auth PQ response budget is counted.
const PQ_RESPOND_WINDOW: std::time::Duration = std::time::Duration::from_secs(1);

/// How many [`respond_pq_link`] calls may be answered within [`PQ_RESPOND_WINDOW`].
///
/// The budget is **global, not per-source**, and this is a decision, not a simplification: on
/// the UDP leg the attacker chooses the source address
/// (`AUTOIFACE-DATA-ACCEPTS-ANY-SOURCE`), so a per-source bucket is evaded by
/// rotating the address at no cost. A global bucket cannot be evaded by rotation.
///
/// Where 8 comes from. The cost of one ML-DSA-65 signature inside `respond_pq_link` was measured
/// (6000 samples, release): p50 900 µs, p95 2.24-2.36 ms. Eight responses in
/// a second ⇒ ≤7.2 ms/s (0.7% of a core) at the median and ≤19 ms/s (1.9%) at p95 —
/// and this is the LOWER bound of the packet cost: on top come the ML-KEM-1024
/// encapsulation, X25519,
/// HKDF and slicing into 11 fragments, so the real share of a core is larger,
/// but the order of magnitude
/// stays the same. Reflection is bounded at 8 × 5226 B ≈ 42 KB/s — the ×2.99 amplification
/// remains, but such a flow stops being a reflector.
///
/// Why this does NOT close the question entirely: the structural half
/// ("who pays a PQ signature at all
/// before authentication") is removed only by the declared
/// cookie round-trip — its secret already sits in the field
/// `PqLinkState::cookie_secret`, and the echo changes the wire format of pre-auth
/// fragments and requires the initiator half. This is a design matter, not a patch;
/// the budget is a cap on the stakes that can be set today.
const PQ_RESPOND_BUDGET_PER_WINDOW: u32 = 8;

/// `PQ-INITIATED-TABLE-HAS-NO-TTL-OR-CAP`: how long our unanswered
/// PQ-Link initiation lives.
///
/// The asymmetry that produced this line: the responder half of this same file
/// is protected by [`PreauthGuard`] (per-source cap, TTL, dedup), while the initiating half had
/// none of the three: an entry in `initiated` was removed in exactly one
/// place, when an LP with a matching `link_id` arrived. The peer stays silent,
/// the LP is lost, the peer is not
/// brought up ⇒ the entry is immortal, and with it the private X25519 and ML-KEM dk:
/// the `Drop` of [`InitiatorEphemeral`] is correct, but it never runs.
///
/// 30 s, the same window as the ratchet handshake (`RATCHET_PENDING_TTL`):
/// the LP arrives within one RTT, not after a minute.
const PQ_INITIATED_TTL: std::time::Duration = std::time::Duration::from_secs(30);

/// The cap on simultaneously pending initiations. Measured: one unfinished attempt
/// costs 6517 B (RSS 4296 → 10660 KB for 1000 initiations), so 64 entries =
/// ~417 KB, a cost that can be stated openly. The order of a legitimate scenario
/// is single digits: that is how many Links a node brings up at the same time.
const MAX_INITIATED_LINKS: usize = 64;

/// Prefix a generic fragment with the marker byte [`PREAUTH_FRAG_MARKER`] for
/// sending to the transport (recognized by `try_parse_packet`).
fn frame_fragment(frag: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(1 + frag.len());
    out.push(PREAUTH_FRAG_MARKER);
    out.extend_from_slice(frag);
    out
}

/// Result of initiating a PQ-Link: the framed LR fragments (the caller broadcasts them) +
/// `expected_link_id` (the caller tracks the pending session by it).
pub struct PqInitiation {
    /// Ready-to-send framed fragments of the PQ-`LinkRequest` (the marker is already there).
    pub framed_fragments: Vec<Vec<u8>>,
    /// `compute_link_id(lr)`: the expected id for the LP match.
    pub expected_link_id: [u8; 16],
}

/// What node.rs must do after reassembling a whole pre-Link packet.
pub enum PqDispatch {
    /// The reassembled LR was handled as the responder: establish this session
    /// (`link_id`, 64B base) and send the framed LP fragments back.
    RespondAndEstablish {
        /// The new Link's id.
        link_id: [u8; 16],
        /// The 64 B session base of the new Link.
        base: Zeroizing<[u8; 64]>,
        /// The LP, as ready-to-send framed fragments.
        framed_lp_fragments: Vec<Vec<u8>>,
        /// `lr.destination_hash`: which of our destinations the LR is addressed to.
        /// The caller checks it against the propagation hash to mark the session
        /// `Propagation` vs `Delivery` (A4c follow-up: link-data demux).
        matched_dest: [u8; ADDRESS_LEN],
    },
    /// The reassembled LP completed the initiated handshake: establish the session
    /// (`link_id`, 64B base) on the initiator's side.
    FinishAndEstablish {
        /// The new Link's id.
        link_id: [u8; 16],
        /// The destination the Link was initiated to.
        dest_hash: [u8; ADDRESS_LEN],
        /// The 64 B session base of the new Link.
        base: Zeroizing<[u8; 64]>,
        /// RNS-C2-S3b: measured handshake RTT (s) = `now − LR_sent`, if
        /// `initiate` recorded a timestamp. The caller sends it in an LRRTT packet.
        rtt: Option<f64>,
    },
    /// Fragment accepted, waiting for more / packet irrelevant (a no-op for the caller).
    Pending,
    /// `PQLINK-RESPOND-AMPLIFIES-TO-UNAUTHENTICATED-SOURCE`: the LR is addressed to us
    /// and fully reassembled, but the pre-auth PQ response budget in the window is exhausted —
    /// [`respond_pq_link`] was NOT called. A separate variant, not
    /// [`Self::GuardRejected`]: the refusals have different causes, and a counter
    /// that answers two questions answers neither.
    RespondBudgetExhausted,
    /// `LINK-PQ-UPGRADE` §10 (Q2): an LR addressed to us is reassembled, and
    /// the responder side of the pre-auth handshake is disabled — no PQ work,
    /// no LinkProof. Links are protected by the in-Link upgrade instead.
    ResponderDisabled,
    /// `IFAC-NO-SEGMENT-DROPS-ARE-UNCOUNTED`: the fragment was REJECTED by the DoS guard
    /// (per-source cap / TTL / dedup). For the caller it is the same no-op as
    /// [`Self::Pending`]: the drop behaviour does not change; only the outcome is separated,
    /// so that it can be counted. A mirror of `AnnounceRelay::HopLimit`,
    /// where a relay refusal has long been named as a separate variant.
    GuardRejected,
}

/// The pre-Link PQ handshake state of one node. Holds the DoS guard
/// (per-source cap + TTL + dedup, the R2 primary defense on the mesh), a rotating
/// cookie secret (anti-amplification, A4c follow-up for the full echo) and
/// the pending table of initiated handshakes (keyed by `expected_link_id`).
pub struct PqLinkState {
    guard: PreauthGuard,
    fragmenter: PreauthFragmenter,
    /// The PQ-Links we initiated: link_id → (hs_id, pending). hs_id
    /// is needed so that our own LP fragments are not reassembled back into us.
    /// Key: `expected_link_id` (not the address).
    initiated: std::collections::HashMap<[u8; LINK_ID_LEN], PqPendingLink>,
    /// RNS-C2-S3b: the moment the LR was sent for link_id, used to measure the handshake RTT
    /// on finish (`now − sent`). Removed together with pending.
    /// Key: `link_id` (not the address).
    sent_at: std::collections::HashMap<[u8; LINK_ID_LEN], Instant>,
    /// `PQLINK-RESPOND-AMPLIFIES-TO-UNAUTHENTICATED-SOURCE`: the start of the current
    /// window and the number of pre-auth PQ responses already given in it.
    /// `None` means no responses
    /// have been given yet. See [`PQ_RESPOND_BUDGET_PER_WINDOW`].
    respond_window: Option<(Instant, u32)>,
    /// S6-A4c R2: a rotating 32B cookie secret (anti-amplification).
    /// The full round-trip echo is an A4c follow-up; on the mesh the primary defense is the guard
    /// per-source cap + TTL (see the doc of cookie.rs).
    #[allow(dead_code)]
    cookie_secret: [u8; min_crypto::cookie::COOKIE_SECRET_LEN],
    /// `LINK-PQ-UPGRADE` §10 (Q2): whether this node answers a pre-auth PQ
    /// `LinkRequest`. `false` in the node; only this module's tests turn it on,
    /// until the pre-auth code is removed.
    responder_enabled: bool,
}

impl PqLinkState {
    /// New state with the given cookie secret (the node rotates it from outside).
    pub fn new(cookie_secret: [u8; min_crypto::cookie::COOKIE_SECRET_LEN]) -> Self {
        Self {
            guard: PreauthGuard::new(),
            fragmenter: PreauthFragmenter::new(PREAUTH_FRAG_MTU),
            initiated: std::collections::HashMap::new(),
            sent_at: std::collections::HashMap::new(),
            respond_window: None,
            cookie_secret,
            responder_enabled: false,
        }
    }

    /// Initiator: build a PQ-`LinkRequest` to `dest_hash`, slice it into
    /// framed fragments (hs_id = `hs_id`), and remember the pending entry by link_id.
    /// The caller broadcasts `framed_fragments`.
    pub fn initiate(
        &mut self,
        dest_hash: [u8; ADDRESS_LEN],
        responder_long_term_pub: [u8; 64],
        responder_mldsa_pub: Option<Box<[u8; ML_DSA_65_PUB_LEN]>>,
        hs_id: HandshakeId,
        now: Instant,
    ) -> PqInitiation {
        let built = build_pq_link_request(dest_hash, responder_long_term_pub, responder_mldsa_pub);
        let expected_link_id = built.pending.expected_link_id;
        let lr_wire = built.lr.to_bytes();
        let framed_fragments = self
            .fragmenter
            .fragment(hs_id, &lr_wire)
            .iter()
            .map(|f| frame_fragment(f))
            .collect();
        // `PQ-INITIATED-TABLE-HAS-NO-TTL-OR-CAP`: we clean BEFORE insertion, so growth
        // drives exactly this call, and there is no other way into the table.
        self.sweep_initiated(now);
        self.initiated.insert(expected_link_id, built.pending);
        // RNS-C2-S3b: remember the moment the LR was sent, to measure the RTT on finish.
        self.sent_at.insert(expected_link_id, now);
        PqInitiation {
            framed_fragments,
            expected_link_id,
        }
    }

    /// `PQ-INITIATED-TABLE-HAS-NO-TTL-OR-CAP`: drop expired initiations, and
    /// if the table still exceeds [`MAX_INITIATED_LINKS`] after that,
    /// drop the oldest ones. Removing an entry drops [`PqPendingLink`], and with it
    /// the `Drop` of `InitiatorEphemeral` runs (zeroing the X25519 private key and
    /// the ML-KEM dk), which never happened without removal.
    ///
    /// It is called from [`Self::initiate`], so the table can exceed the cap
    /// only between two initiations, never after. There is no separate tick for
    /// a lone expired entry, on purpose: its cost is one entry, and
    /// three instruments would have to be added for such a tick.
    fn sweep_initiated(&mut self, now: Instant) {
        let expired: Vec<[u8; LINK_ID_LEN]> = self
            .sent_at
            .iter()
            .filter(|(_, sent)| now.saturating_duration_since(**sent) > PQ_INITIATED_TTL)
            .map(|(id, _)| *id)
            .collect();
        for id in expired {
            self.initiated.remove(&id);
            self.sent_at.remove(&id);
        }
        while self.initiated.len() >= MAX_INITIATED_LINKS {
            // The oldest by `sent_at`; an entry without a timestamp
            // is impossible (both are inserted together), but if one existed, it would
            // be the first candidate.
            let Some(oldest) = self
                .initiated
                .keys()
                .min_by_key(|id| self.sent_at.get(*id).copied())
                .copied()
            else {
                break;
            };
            self.initiated.remove(&oldest);
            self.sent_at.remove(&oldest);
        }
    }

    /// `PQLINK-RESPOND-AMPLIFIES-TO-UNAUTHENTICATED-SOURCE`: charge one
    /// pre-auth PQ response against the window budget. `false` ⇒ the budget is exhausted,
    /// so [`respond_pq_link`] must not be called.
    fn charge_respond_budget(&mut self, now: Instant) -> bool {
        let (started, used) = match self.respond_window {
            Some((started, used)) if now.saturating_duration_since(started) < PQ_RESPOND_WINDOW => {
                (started, used)
            }
            // The window has not started or has expired; start a new one FROM `now`.
            _ => (now, 0),
        };
        if used >= PQ_RESPOND_BUDGET_PER_WINDOW {
            self.respond_window = Some((started, used));
            return false;
        }
        self.respond_window = Some((started, used + 1));
        true
    }

    /// Receive one pre-Link fragment from `from`. `frag` is the raw
    /// `[hs_id|seq|total|payload]` (the parser has already stripped the marker). Reassembles
    /// through the guard; on Complete it parses the LR/LP and returns a [`PqDispatch`].
    ///
    /// `me` is our long-term identity (for signing LP as responder /
    /// the address check). `is_for_me` is the predicate: is the LR addressed to us?
    /// (the caller compares `lr.destination_hash` with its own destinations;
    /// it is delegated because the node knows the delivery/propagation hashes).
    pub fn on_fragment<F: Fn(&LinkRequest) -> bool>(
        &mut self,
        frag: &[u8],
        from: TransportAddr,
        now: Instant,
        me: &PrivateIdentity,
        is_for_me: F,
    ) -> PqDispatch {
        let Some(hs_id) = peek_hs_id(frag) else {
            return PqDispatch::Pending;
        };
        let bytes = match self.guard.receive(frag, from, now) {
            Ok(GuardOutcome::Complete(b)) => b,
            Ok(GuardOutcome::Pending) => return PqDispatch::Pending,
            Err(e) => {
                tracing::trace!(error = %e, ?from, "preauth guard rejected a fragment");
                return PqDispatch::GuardRejected;
            }
        };

        // The reassembled packet is either an LR (responder side) or an LP (initiator).
        // Distinguished by the flags byte via typed parsers: LR =
        // LinkRequest+Single, LP = Proof+Link (both from_bytes validate the flags).
        if let Ok(lr) = LinkRequest::from_bytes(&bytes) {
            if lr.initiator_mlkem_ek.is_none() {
                tracing::debug!(?from, "PQ pre-Link LR without ML-KEM EK — fail-closed");
                return PqDispatch::Pending;
            }
            if !is_for_me(&lr) {
                tracing::debug!(?from, "PQ LR not to our destination — ignored");
                return PqDispatch::Pending;
            }
            if !self.responder_enabled {
                tracing::debug!(?from, "PQ LR: the pre-auth responder is disabled");
                return PqDispatch::ResponderDisabled;
            }
            // `PQLINK-RESPOND-AMPLIFIES-TO-UNAUTHENTICATED-SOURCE`: below
            // come the ML-KEM-1024 encapsulation, X25519, HKDF, the Ed25519 and
            // ML-DSA-65 signatures: all of it BEFORE any authentication, for
            // a source that the attacker chooses itself on the UDP leg. The gate
            // sits between `is_for_me` and this work.
            if !self.charge_respond_budget(now) {
                tracing::debug!(
                    ?from,
                    "PQ LR: pre-auth response budget exhausted in the window"
                );
                return PqDispatch::RespondBudgetExhausted;
            }
            let Some((lp, base)) = respond_pq_link(&lr, me) else {
                tracing::debug!(?from, "respond_pq_link fail-closed");
                return PqDispatch::Pending;
            };
            let link_id = compute_lr_id(&lr);
            // The echo carries the same hs_id on LP fragments ⇒ the initiator correlates.
            let framed_lp_fragments = self
                .fragmenter
                .fragment(hs_id, &lp.to_bytes())
                .iter()
                .map(|f| frame_fragment(f))
                .collect();
            return PqDispatch::RespondAndEstablish {
                link_id,
                base,
                framed_lp_fragments,
                matched_dest: lr.destination_hash,
            };
        }

        if let Ok(lp) = LinkProof::from_bytes(&bytes) {
            let Some(pending) = self.initiated.remove(&lp.link_id) else {
                tracing::debug!(?from, "PQ LP without a matching pending — ignored");
                return PqDispatch::Pending;
            };
            let dest_hash = pending.dest_hash;
            let link_id = pending.expected_link_id;
            // RNS-C2-S3b: handshake RTT = now − the moment the LR was sent.
            let rtt = self
                .sent_at
                .remove(&link_id)
                .map(|t| now.saturating_duration_since(t).as_secs_f64());
            let Some(base) = finish_pq_link(pending, &lp) else {
                tracing::debug!(?from, "finish_pq_link rejected LP (verify/CT)");
                return PqDispatch::Pending;
            };
            return PqDispatch::FinishAndEstablish {
                link_id,
                dest_hash,
                base,
                rtt,
            };
        }

        tracing::trace!(
            ?from,
            len = bytes.len(),
            "reassembled packet is neither LR nor LP"
        );
        PqDispatch::Pending
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Full PQ handshake: build → respond → finish ⇒ both sides derive
    /// the identical 64B session base.
    #[test]
    fn pq_handshake_roundtrip_matching_base() {
        let responder = PrivateIdentity::generate();
        let responder_lt_pub = responder.public().to_bytes();
        let built = build_pq_link_request(
            [0x42; ADDRESS_LEN],
            responder_lt_pub,
            Some(Box::new(responder.mldsa_public_bytes())),
        );

        let (lp, resp_base) = respond_pq_link(&built.lr, &responder).expect("respond");
        let init_base = finish_pq_link(built.pending, &lp).expect("finish");
        assert_eq!(&init_base[..], &resp_base[..], "session-base must match");
    }

    /// Signature over the CT: a tampered CT ⇒ the initiator's verify fails ⇒ None.
    #[test]
    fn tampered_ct_fails_signature() {
        let responder = PrivateIdentity::generate();
        let responder_lt_pub = responder.public().to_bytes();
        let built = build_pq_link_request(
            [0x42; ADDRESS_LEN],
            responder_lt_pub,
            Some(Box::new(responder.mldsa_public_bytes())),
        );
        let (mut lp, _) = respond_pq_link(&built.lr, &responder).expect("respond");
        // corrupt the CT: the signature over signed_data_for_proof_pq will not match
        if let Some(ct) = lp.responder_mlkem_ct.as_mut() {
            ct[0] ^= 0xFF;
        }
        assert!(finish_pq_link(built.pending, &lp).is_none());
    }

    /// A foreign responder long-term key ⇒ verify fails ⇒ None.
    #[test]
    fn wrong_responder_identity_rejected() {
        let responder = PrivateIdentity::generate();
        let attacker = PrivateIdentity::generate();
        // pending waits for the ATTACKER, but the LP is signed by the RESPONDER
        let built = build_pq_link_request(
            [0x42; ADDRESS_LEN],
            attacker.public().to_bytes(),
            Some(Box::new(attacker.mldsa_public_bytes())),
        );
        let (lp, _) = respond_pq_link(&built.lr, &responder).expect("respond");
        assert!(finish_pq_link(built.pending, &lp).is_none());
    }

    /// `PQLINK-MLDSA-CHECK-CONDITIONAL`: an LP without the ML-DSA half does not
    /// open the Link, even when the peer's ML-DSA key is unknown to us and there is
    /// nothing to check the signature against.
    ///
    /// Red arm on the tree BEFORE the fix: `finish_pq_link` returned
    /// `Some(base)`: the Ed25519 signature matched, and the ML-DSA check under
    /// `if let Some(..)` simply never ran. That is, not knowing the peer's key
    /// silently lowered the signature class to a single classical Ed25519, whereas
    /// the neighbouring fields of the same frame (`signalling`, ML-KEM CT) sit on
    /// `?` and are fail-closed.
    #[test]
    fn lp_without_a_bound_mldsa_key_is_rejected() {
        let responder = PrivateIdentity::generate();
        // The initiator does not know the peer's ML-DSA key; the LP itself is honest —
        // the responder signed both halves.
        let built = build_pq_link_request([0x42; ADDRESS_LEN], responder.public().to_bytes(), None);
        let (lp, _) = respond_pq_link(&built.lr, &responder).expect("respond");
        assert!(
            lp.responder_mldsa_sig.is_some(),
            "test precondition: LP carries an ML-DSA signature, there is nothing to check it \
                against"
        );
        assert!(
            finish_pq_link(built.pending, &lp).is_none(),
            "the Link opened on Ed25519 alone — the hybrid requires both halves"
        );
    }

    /// `PQ-INITIATED-TABLE-HAS-NO-TTL-OR-CAP`: initiations that nobody answered
    /// do not pile up.
    ///
    /// Numbers: before the fix the table held **200 of 200** entries (in the measurement
    /// the figure was 1000 of 1000, RSS 4296 → 10660 KB, 6517 B per entry); after the fix it is
    /// exactly [`MAX_INITIATED_LINKS`]. Each removed entry drops
    /// `InitiatorEphemeral`, that is, it zeroes the private X25519 and ML-KEM dk;
    /// without removal, `Drop` never ran.
    #[test]
    fn unanswered_initiations_are_capped() {
        let now = Instant::now();
        let responder = PrivateIdentity::generate();
        let lt_pub = responder.public().to_bytes();
        let mldsa_pub = responder.mldsa_public_bytes();
        let mut st = PqLinkState::new([0xC0; 32]);
        const ATTEMPTS: u32 = 200;
        for i in 0..ATTEMPTS {
            let mut dest = [0u8; ADDRESS_LEN];
            dest[..4].copy_from_slice(&i.to_be_bytes());
            st.initiate(dest, lt_pub, Some(Box::new(mldsa_pub)), [0x77; 16], now);
        }
        assert_eq!(
            st.initiated.len(),
            MAX_INITIATED_LINKS,
            "{ATTEMPTS} initiations without a single LP left the table without a ceiling"
        );
        assert_eq!(
            st.sent_at.len(),
            st.initiated.len(),
            "sent_at must go together with initiated — otherwise TTL measures the wrong thing"
        );
    }

    /// The same line, second half: an expired initiation is removed by TTL,
    /// not only under cap pressure.
    #[test]
    fn stale_initiations_expire_by_ttl() {
        let now = Instant::now();
        let responder = PrivateIdentity::generate();
        let lt_pub = responder.public().to_bytes();
        let mldsa_pub = responder.mldsa_public_bytes();
        let mut st = PqLinkState::new([0xC0; 32]);
        st.initiate(
            [0x11; ADDRESS_LEN],
            lt_pub,
            Some(Box::new(mldsa_pub)),
            [0x77; 16],
            now,
        );
        assert_eq!(st.initiated.len(), 1, "first initiation recorded");
        let later = now + PQ_INITIATED_TTL + std::time::Duration::from_secs(1);
        st.initiate(
            [0x22; ADDRESS_LEN],
            lt_pub,
            Some(Box::new(mldsa_pub)),
            [0x78; 16],
            later,
        );
        assert_eq!(
            st.initiated.len(),
            1,
            "the stale initiation survived alongside the fresh one"
        );
    }

    /// Non-PQ LR (no ML-KEM EK) ⇒ respond fail-closed (None).
    #[test]
    fn non_pq_lr_rejected_fail_closed() {
        let responder = PrivateIdentity::generate();
        let mut built =
            build_pq_link_request([0x42; ADDRESS_LEN], responder.public().to_bytes(), None);
        built.lr.initiator_mlkem_ek = None; // classical LR
        assert!(respond_pq_link(&built.lr, &responder).is_none());
    }

    /// Splice: an LP from handshake-A cannot be applied to pending-B (link_id mismatch).
    #[test]
    fn lp_link_id_mismatch_rejected() {
        let responder = PrivateIdentity::generate();
        let responder_lt_pub = responder.public().to_bytes();
        let built_a = build_pq_link_request(
            [0x11; ADDRESS_LEN],
            responder_lt_pub,
            Some(Box::new(responder.mldsa_public_bytes())),
        );
        let built_b = build_pq_link_request(
            [0x22; ADDRESS_LEN],
            responder_lt_pub,
            Some(Box::new(responder.mldsa_public_bytes())),
        );
        let (lp_a, _) = respond_pq_link(&built_a.lr, &responder).expect("respond A");
        // pending B + LP A ⇒ the link_id will not match
        assert!(finish_pq_link(built_b.pending, &lp_a).is_none());
    }

    /// `LINK-PQ-UPGRADE` §10: a node's `PqLinkState` does not answer a
    /// pre-auth PQ `LinkRequest` — the LR is reassembled and addressed to it,
    /// and nothing is sent back. Control: the same fragments with the responder
    /// on give a LinkProof (`pq_link_state_full_glue_roundtrip`).
    #[test]
    fn a_node_does_not_answer_a_preauth_pq_link_request() {
        let responder = PrivateIdentity::generate();
        let now = Instant::now();
        let mut init_state = PqLinkState::new([0xC0; 32]);
        let mut resp_state = PqLinkState::new([0xC1; 32]);
        let hs_id: HandshakeId = [0x42; 16];
        let init = init_state.initiate(
            [0x42; ADDRESS_LEN],
            responder.public().to_bytes(),
            Some(Box::new(responder.mldsa_public_bytes())),
            hs_id,
            now,
        );
        let from = TransportAddr::Ble([0x1A; ADDRESS_LEN]);
        let outcomes: Vec<_> = init
            .framed_fragments
            .iter()
            .map(|framed| resp_state.on_fragment(&framed[1..], from, now, &responder, |_| true))
            .collect();
        assert!(
            matches!(outcomes.last(), Some(PqDispatch::ResponderDisabled)),
            "the last fragment completes the LR and meets the disabled responder"
        );
        assert!(outcomes
            .iter()
            .all(|o| !matches!(o, PqDispatch::RespondAndEstablish { .. })));
    }

    /// A4c glue: PqLinkState runs the full handshake through the framed fragments
    /// (initiate → responder.on_fragment → initiator.on_fragment) ⇒ both
    /// sides derive the identical 64B session base, and the link_id matches.
    #[test]
    fn pq_link_state_full_glue_roundtrip() {
        let now = Instant::now();
        let init_addr = TransportAddr::Ble([0x1A; ADDRESS_LEN]);
        let resp_addr = TransportAddr::Ble([0x2B; ADDRESS_LEN]);
        let responder = PrivateIdentity::generate();
        let responder_lt_pub = responder.public().to_bytes();
        let dest = [0x42; ADDRESS_LEN];

        let mut init_state = PqLinkState::new([0xC0; 32]);
        let mut resp_state = PqLinkState::new([0xC1; 32]);
        resp_state.responder_enabled = true;

        // The initiator builds the PQ-LR + framed fragments.
        let hs_id: HandshakeId = [0x77; 16];
        let init = init_state.initiate(
            dest,
            responder_lt_pub,
            Some(Box::new(responder.mldsa_public_bytes())),
            hs_id,
            now,
        );
        assert!(
            init.framed_fragments.len() >= 4,
            "PQ-LR > MTU ⇒ ≥4 fragments"
        );
        // the marker is present on every fragment.
        assert!(init
            .framed_fragments
            .iter()
            .all(|f| f[0] == PREAUTH_FRAG_MARKER));

        // The responder reassembles the LR (the marker is stripped, as the transport parser does).
        let mut resp_out = None;
        for framed in &init.framed_fragments {
            let frag = &framed[1..];
            match resp_state.on_fragment(frag, init_addr, now, &responder, |_| true) {
                PqDispatch::RespondAndEstablish {
                    link_id,
                    base,
                    framed_lp_fragments,
                    matched_dest,
                } => {
                    assert_eq!(link_id, init.expected_link_id);
                    assert_eq!(matched_dest, dest, "matched_dest = LR destination");
                    resp_out = Some((link_id, base, framed_lp_fragments));
                }
                PqDispatch::Pending => {}
                PqDispatch::GuardRejected => panic!("guard rejected its own LR fragment"),
                PqDispatch::RespondBudgetExhausted => panic!("response budget cannot run out"),
                PqDispatch::FinishAndEstablish { .. } => panic!("responder does not finish"),
                PqDispatch::ResponderDisabled => panic!("the responder is enabled here"),
            }
        }
        let (resp_link_id, resp_base, lp_frags) =
            resp_out.expect("responder assembled LR + replied");

        // The initiator reassembles the LP → finish.
        let mut init_out = None;
        let init_me = PrivateIdentity::generate(); // LP verify needs no initiator long-term key
        for framed in &lp_frags {
            let frag = &framed[1..];
            match init_state.on_fragment(frag, resp_addr, now, &init_me, |_| true) {
                PqDispatch::FinishAndEstablish {
                    link_id,
                    dest_hash,
                    base,
                    rtt,
                } => {
                    assert_eq!(link_id, init.expected_link_id);
                    assert_eq!(dest_hash, dest);
                    assert!(rtt.is_some(), "RTT measured (initiate recorded sent_at)");
                    init_out = Some((link_id, base));
                }
                PqDispatch::Pending => {}
                PqDispatch::GuardRejected => panic!("guard rejected its own LP fragment"),
                PqDispatch::RespondBudgetExhausted => panic!("initiator spends no response budget"),
                PqDispatch::RespondAndEstablish { .. } => panic!("initiator does not respond"),
                PqDispatch::ResponderDisabled => panic!("initiator does not respond"),
            }
        }
        let (init_link_id, init_base) = init_out.expect("initiator assembled LP + finished");

        assert_eq!(init_link_id, resp_link_id, "link_id matches");
        assert_eq!(&init_base[..], &resp_base[..], "session-base is identical");
    }

    /// `PQLINK-RESPOND-AMPLIFIES-TO-UNAUTHENTICATED-SOURCE`: within the window, the
    /// responder pays the PQ work no more than [`PQ_RESPOND_BUDGET_PER_WINDOW`]
    /// times, however many whole pre-auth LRs arrive.
    ///
    /// The scene is chosen so that the **existing** gates do not cut the flood, and
    /// the instrument zero cannot be confused with their work: each LR has its own
    /// `hs_id` (the `PreauthGuard` dedup is irrelevant), each LR is fed whole before the
    /// next one (the per-source cap of 4 SIMULTANEOUS buffers is irrelevant), and all
    /// LRs are addressed to us (`is_for_me` is irrelevant). The only thing that
    /// distinguishes them is the budget.
    ///
    /// Both outcomes were read before the run and both were counted: 8 responses and 3 refusals
    /// out of 11 submitted LRs. The count of "how many reached the gate" is a separate assert:
    /// without it, zero responses would read as "the LRs did not reassemble" rather than
    /// "the budget fired".
    #[test]
    fn respond_budget_caps_preauth_pq_work_per_window() {
        const EXTRA: u32 = 3;
        let t0 = Instant::now();
        let attacker = TransportAddr::Ble([0x9E; ADDRESS_LEN]);
        let responder = PrivateIdentity::generate();
        let responder_lt_pub = responder.public().to_bytes();
        let dest = [0x42; ADDRESS_LEN];

        let mut resp_state = PqLinkState::new([0xC1; 32]);
        resp_state.responder_enabled = true;

        /// Feed the responder ONE whole pre-auth LR and return its outcome.
        /// `Pending` is not treated as terminal: it means "the fragments have not
        /// run out yet", and the arm must drive the LR to the end.
        fn feed_one_lr(
            resp_state: &mut PqLinkState,
            responder: &PrivateIdentity,
            responder_lt_pub: [u8; 64],
            dest: [u8; ADDRESS_LEN],
            from: TransportAddr,
            hs_seed: u8,
            now: Instant,
        ) -> PqDispatch {
            let mut init_state = PqLinkState::new([0xC0; 32]);
            let init = init_state.initiate(dest, responder_lt_pub, None, [hs_seed; 16], now);
            let mut outcome = PqDispatch::Pending;
            for framed in &init.framed_fragments {
                outcome = resp_state.on_fragment(&framed[1..], from, now, responder, |_| true);
            }
            outcome
        }

        let mut answered = 0u32;
        let mut refused = 0u32;
        let mut reached_gate = 0u32;
        let total = PQ_RESPOND_BUDGET_PER_WINDOW + EXTRA;
        for i in 0..total {
            let outcome = feed_one_lr(
                &mut resp_state,
                &responder,
                responder_lt_pub,
                dest,
                attacker,
                i as u8,
                t0,
            );
            match outcome {
                PqDispatch::RespondAndEstablish { .. } => {
                    answered += 1;
                    reached_gate += 1;
                }
                PqDispatch::RespondBudgetExhausted => {
                    refused += 1;
                    reached_gate += 1;
                }
                other => panic!(
                    "LR #{i} did not reach the gate: {}",
                    match other {
                        PqDispatch::Pending => "Pending (LR not assembled)",
                        PqDispatch::GuardRejected =>
                            "GuardRejected (the scene touches the DoS guard)",
                        _ => "FinishAndEstablish (wrong end)",
                    }
                ),
            }
        }
        assert_eq!(
            reached_gate, total,
            "execution proof: all submitted LRs must reach the gate"
        );
        assert_eq!(
            answered, PQ_RESPOND_BUDGET_PER_WINDOW,
            "responses exactly at the window budget"
        );
        assert_eq!(refused, EXTRA, "the remaining LRs got no PQ response");

        // The window rolls: beyond its edge the budget is full again.
        let after = t0 + PQ_RESPOND_WINDOW + std::time::Duration::from_millis(1);
        let outcome = feed_one_lr(
            &mut resp_state,
            &responder,
            responder_lt_pub,
            dest,
            attacker,
            0xF0,
            after,
        );
        assert!(
            matches!(outcome, PqDispatch::RespondAndEstablish { .. }),
            "beyond the window the responder must answer again — otherwise the budget would be a \
                connection cut-off instead of a rate ceiling"
        );
    }

    /// Restore-LR PQ (R6): carries BOTH the ML-KEM EK AND restore_marker; the handshake
    /// is crypto-symmetric (marker = post-LP semantic, not a trust anchor).
    #[test]
    fn pq_restore_lr_carries_ek_and_marker() {
        let responder = PrivateIdentity::generate();
        let fp = min_ratchet::StateFingerprint {
            epoch: 7,
            fingerprint: [0x99u8; 16],
        };
        let built = build_pq_restore_link_request(
            [0xCD; ADDRESS_LEN],
            responder.public().to_bytes(),
            Some(Box::new(responder.mldsa_public_bytes())),
            fp,
        );
        assert!(
            built.lr.initiator_mlkem_ek.is_some(),
            "restore-LR carries ML-KEM EK"
        );
        let marker = built
            .lr
            .restore_marker
            .expect("restore-marker must reach the wire");
        assert_eq!(marker.epoch, 7);
        assert_eq!(
            marker.blinded,
            blind_restore_fingerprint(&[0x99u8; 16], &marker.salt),
            "blinded = SHA-256(fingerprint‖salt)[:16] over the correct fingerprint and salt from \
                the wire"
        );
        // A full handshake over the restore LR ⇒ a symmetric base.
        let (lp, resp_base) = respond_pq_link(&built.lr, &responder).expect("respond");
        let init_base = finish_pq_link(built.pending, &lp).expect("finish");
        assert_eq!(&init_base[..], &resp_base[..]);
    }

    /// S8c-6 core (anti-PQ theatre): the Ed25519 signature is valid, but the ML-DSA pong
    /// is bound to a DIFFERENT key (as with a quantum forgery of Ed25519 + substitution of
    /// ML-DSA) ⇒ finish rejects it (verify against the bound key from the path table).
    #[test]
    fn bound_mldsa_mismatch_rejected_even_with_valid_ed25519() {
        let responder = PrivateIdentity::generate();
        let attacker = PrivateIdentity::generate();
        // pending: the responder's core (Ed25519/x25519) ⇒ the Ed25519 verify passes;
        // but the bound ML-DSA pub belongs to the attacker ⇒ the ML-DSA verify fails.
        let built = build_pq_link_request(
            [0x42; ADDRESS_LEN],
            responder.public().to_bytes(),
            Some(Box::new(attacker.mldsa_public_bytes())),
        );
        let (lp, _) = respond_pq_link(&built.lr, &responder).expect("respond");
        assert!(
            finish_pq_link(built.pending, &lp).is_none(),
            "Ed25519 ok, but bound ML-DSA ≠ signer ⇒ reject"
        );
    }

    /// S8c-6: tamper with the ML-DSA signature of LP ⇒ finish rejects it (Ed25519 intact).
    #[test]
    fn tampered_mldsa_sig_rejected() {
        let responder = PrivateIdentity::generate();
        let built = build_pq_link_request(
            [0x42; ADDRESS_LEN],
            responder.public().to_bytes(),
            Some(Box::new(responder.mldsa_public_bytes())),
        );
        let (mut lp, _) = respond_pq_link(&built.lr, &responder).expect("respond");
        if let Some(sig) = lp.responder_mldsa_sig.as_mut() {
            sig[0] ^= 0xFF;
        }
        assert!(finish_pq_link(built.pending, &lp).is_none());
    }

    /// S8c-6 fail-closed: the bound ML-DSA pub is known, but the LP has no ML-DSA signature
    /// (a downgrade attempt) ⇒ finish rejects it.
    #[test]
    fn missing_mldsa_sig_rejected_when_bound() {
        let responder = PrivateIdentity::generate();
        let built = build_pq_link_request(
            [0x42; ADDRESS_LEN],
            responder.public().to_bytes(),
            Some(Box::new(responder.mldsa_public_bytes())),
        );
        let (mut lp, _) = respond_pq_link(&built.lr, &responder).expect("respond");
        lp.responder_mldsa_sig = None; // strip PQ-proof
        assert!(finish_pq_link(built.pending, &lp).is_none());
    }
}
