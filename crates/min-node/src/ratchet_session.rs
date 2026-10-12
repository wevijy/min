// SPDX-License-Identifier: Apache-2.0
//! A-S4c2: `RatchetRegistry` — orchestration of PQXDH→MLS handshakes and
//! app-message encrypt/decrypt over direct Link (sans-io).
//!
//! Wire — `DataPacket-over-Link` with `ctx = CONTEXT_RATCHET` (0x10):
//!   `seal_link(link_key, link_id, dir, flags, plain)`
//!   - `flags = F_MLS_HANDSHAKE` ⇒ `plain` = handshake-stream
//!     (subtype-prefixed, see [`min_ratchet::handshake`]);
//!   - `flags = F_MLS_APP_MESSAGE` ⇒ `plain` = TLS-bytes MLS PrivateMessage
//!     (`Session::encrypt` output).
//!
//! `RELAY-DOES-NOT-CHECK-MTU` (R): ML-KEM-1024 makes the handshake stages
//! structurally oversized for the relay (BUNDLE_REQUEST 1711 B / RESPONSE_AND_KP
//! 2056 B / WELCOME 992 B against a ceiling of 499 B) — a stage that does not fit in
//! [`min_packet::mtu::LINK_MDU`] travels as a Resource over the already-up Link
//! instead of one raw frame (`wrap_handshake_resource`/`send_ratchet_stage`
//! in `min-node/src/node.rs`), by the same trick as `PKT-F12-mtu-policy`, for
//! app bodies. BUNDLE_REQUEST is the only stage with no addressee on the receiving
//! side (`dest_for_link` is still empty), so it is preceded by an empty
//! raw marker `F_MLS_HANDSHAKE_RESOURCE_ANNOUNCE`
//! (see [`RatchetRegistry::accepts_resource_handshake`]).
//!
//! Identity binding (MITM defense): after Established we check
//! `Session::other_member_credential()` against the peer's long-term Ed25519 from
//! path_table; a mismatch ⇒ `Failed` (NOT Established).
//!
//! Concurrent-init tiebreak: `my_dest_hash < peer_dest_hash` ⇒ keep my
//! Initiator, drop received bundle; otherwise ⇒ drop mine, transition to Responder.
//! See the unit test below.
//!
//! Sans-io: returns [`RatchetAction`] to the caller — it wraps,
//! broadcasts and emits `NodeEvent`. Mirrors the `resource_session` pattern.
//!
//! ## What is settled here (former "Carries" block A-S4c1 — all six closed)
//! - **Persistence.** The Session survives a restart: every state-mutating operation
//!   goes through `persist_after_op` → `mls_state_save_cas`, restored on boot.
//! - **Link.** Session lifetime is synchronized with the Link
//!   (`on_link_closed` → [`LinkClosedOutcome`]), not "a new Link per
//!   handshake".
//! - **N>2.** The group wire lives in [`crate::group_session`]; here it is exactly
//!   1:1, by design, not deferred.
//! - **Several sessions per peer = rotate.** Established + a new
//!   BUNDLE_REQUEST = rekey slot (the peer lost its MLS state — with a live
//!   snapshot it would take the restore-LR fast path, not BUNDLE). Rotate
//!   completes ONLY with a valid WELCOME (identity binding); until then the old
//!   session keeps working — a spoofed bundle does not tear down the working session (anti-DoS).
//!   Parallel sessions on SEVERAL devices of one identity = MULTIDEV
//!   (post-v1, separate identity-handoff design).
//! - **Routing.** PQ-BODY-1 P1b: 1-1 `SendLxmf` (`channel_id_hex == None`)
//!   is intercepted in `node_loop` and goes via secure MLS — the default
//!   is flipped; there is no opportunistic fallback for a 1-1 body (fail-closed).
//!   `SendLxmfSecure` remains an explicit command over an already Established session.
//! - **MISS.** Pathfinder resume is wired in: PathRequest +
//!   `pending_secure_establish`, resumed on `AnnounceReceived`
//!   (rather than an honest Failed, as originally planned).

use min_identity::ADDRESS_LEN;
use min_packet::LINK_ID_LEN;
use std::collections::{HashMap, HashSet, VecDeque};
use std::time::{Duration, Instant};

use crate::clock::Clock;
use min_crypto::wrapper::flags::*;
use min_identity::PrivateIdentity;
use min_packet::CONTEXT_RATCHET;
use min_ratchet::handshake::{
    HandshakeInitiator, HandshakeResponder, HS_TYPE_BUNDLE_REQUEST, HS_TYPE_RESPONSE_AND_KP,
    HS_TYPE_WELCOME, INITIATOR_DEST_HASH_LEN,
};
use min_ratchet::{Identity, RatchetError, Session};

use crate::events::LinkRole;

/// TTL for Pending sessions (handshake timeout). LP/BUNDLE/RESPONSE/WELCOME
/// must finish within this window; otherwise `gc_expired` evicts it and the caller
/// emits `SecureSessionFailed{reason="handshake timeout"}`.
pub const RATCHET_PENDING_TTL: Duration = Duration::from_secs(30);

/// SIM-FIND-6: base of the retransmit backoff for handshake stages over the Link
/// (BUNDLE_REQUEST / RESPONSE_AND_KP / WELCOME). One drop of any stage
/// used to mean a stall until the 30s gc (RESPONSE lost) or permanent divergence
/// Established-initiator ↔ PendingResponder (WELCOME lost). The schedule
/// 1s/2s/4s, summing to 7s « [`RATCHET_PENDING_TTL`]. Duplicates are safe:
/// BUNDLE is idempotent (SIM-FIND-4); a stray RESPONSE/WELCOME puts the entry
/// back in place (put-back).
pub const HS_RETRANSMIT_BASE: Duration = Duration::from_secs(1);
/// SIM-FIND-6: maximum retransmits of one handshake stage.
pub const HS_RETRANSMIT_MAX_ATTEMPTS: u32 = 3;

/// SIM-FIND-6: whether it is time to retransmit the stage (exponential backoff).
fn hs_retransmit_due(now: Instant, last_sent: Instant, attempts: u32) -> bool {
    attempts < HS_RETRANSMIT_MAX_ATTEMPTS
        && now.saturating_duration_since(last_sent) >= HS_RETRANSMIT_BASE * (1u32 << attempts)
}

/// `COLD-START-STALL-UNDER-LOSS`: the stage exhausted its retransmits and its last
/// window has also passed — there is nothing more to wait for from it.
///
/// Verbatim the same condition by which [`Entry::Established`] drops
/// `welcome_retx`; here it applies to the handshake itself.
/// Why the entry was removed by [`RatchetRegistry::gc_expired`]. The discriminator
/// is needed not for the report but for the user: `Ttl` — the handshake really did
/// not complete, an honest `Failed` on screen; `StageExhausted` — the stage gave up,
/// the queue will immediately raise a new attempt, and an error in the UI would be false.
/// Previously both cases went to the UI with one text "timeout (>30s without completion)",
/// and with fail-fast it became doubly wrong (`COLD-START-STALL-UNDER-LOSS`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExpiredBy {
    /// Entry older than [`RATCHET_PENDING_TTL`].
    Ttl,
    /// The handshake stage exhausted its retransmits (+ grace, if set).
    StageExhausted,
}

fn hs_stage_exhausted(now: Instant, last_sent: Instant, attempts: u32, grace: Duration) -> bool {
    attempts >= HS_RETRANSMIT_MAX_ATTEMPTS
        && now.saturating_duration_since(last_sent)
            >= HS_RETRANSMIT_BASE * (1u32 << (HS_RETRANSMIT_MAX_ATTEMPTS - 1)) + grace
}

/// Why a ratchet registry call failed.
#[derive(Debug, thiserror::Error)]
pub enum RatchetSessionError {
    /// The Link AEAD wrap or unwrap failed, or the wrapped bytes were malformed.
    #[error("ratchet wrap/unwrap: {0}")]
    Wrap(String),
    /// An MLS or handshake operation of `min-ratchet` failed.
    #[error("ratchet: {0}")]
    Ratchet(String),
    /// The registry holds no entry, or one in the wrong state, for the call.
    #[error("registry: {0}")]
    Registry(String),
    /// TASK-314: the store refused the session state, so a message that
    /// opened is not kept and must not be proven to its sender.
    #[error("store: {0}")]
    Store(String),
}

/// Outcome of an attempt to start a handshake from the initiator side.
///
/// ANNOUNCE-A5: "already in flight" stopped being an error. Before the slim-down the handshake
/// started right at send and managed to finish between announces; after the
/// slim-down, the first contact costs a bundle fetch, and that window routinely catches
/// an announce-driven resume — that is, a SECOND establish attempt to the same peer.
/// Counting it as a refusal would fail the user's send exactly when
/// the session is already coming up (SIM-FIND-4: a duplicate must be a no-op).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StartInitiator {
    /// Handshake started — the caller must send the LR.
    Started,
    /// A handshake with this peer is already running; nothing to do, wait for the existing one.
    AlreadyInFlight,
}

impl From<RatchetError> for RatchetSessionError {
    fn from(e: RatchetError) -> Self {
        RatchetSessionError::Ratchet(e.to_string())
    }
}

/// Sans-io output: the caller does the I/O itself (broadcast / emit-event /
/// store-update).
#[derive(Debug, Clone)]
pub enum RatchetAction {
    /// Wrap `plain` via [`wrap_for_ratchet`] and send it as
    /// `DataPacket::new_for_link(link_id, wrapped, CONTEXT_RATCHET)`.
    SendOnLink {
        /// The Link to send on.
        link_id: [u8; 16],
        /// The `F_MLS_*` flags byte, sent in clear and authenticated as AAD.
        wrapper_flags: u8,
        /// The handshake or app bytes to wrap.
        plain: Vec<u8>,
    },
    /// Emit `NodeEvent::SecureSessionEstablished`.
    Established {
        /// The peer the session is with.
        dest_hash: [u8; ADDRESS_LEN],
        /// This node's role in the handshake.
        role: LinkRole,
    },
    /// Emit `NodeEvent::SecureSessionFailed{reason}`.
    Failed {
        /// The peer the handshake was with.
        dest_hash: [u8; ADDRESS_LEN],
        /// Why it failed, for the event and the log.
        reason: String,
    },
    /// Decrypted app message (TLS bytes of raw signed LXMF by
    /// the `SendLxmfSecure` convention). The caller parses it via `min_lxmf` and
    /// emits `LxmfReceived`.
    DecryptedApp {
        /// The peer that sent it.
        dest_hash: [u8; ADDRESS_LEN],
        /// The decrypted bytes.
        plaintext: Vec<u8>,
    },
    /// `A-S1-DRIFT-AUTHENTICATED-PATH`: emit `NodeEvent::SessionDesyncDetected`.
    ///
    /// Returned when [`DESYNC_DECRYPT_FAILURES`] app messages in a row do not
    /// decrypt on an **Established** session. This is the authenticated
    /// path: the session was set up via identity binding, the packet arrived on its
    /// link, and the link key matched — that is, the author is exactly that peer, not a neighbour
    /// on the interface who guessed the epoch. This is exactly what the signal lacked for
    /// restore-LR, which is why it was removed (see `link_restore`).
    ///
    /// The diagnosis here is honestly two-fold and is told apart by epochs: `peer_epoch !=
    /// own_epoch` — the sides drifted apart by epoch; equal — the state diverged
    /// within one epoch. The two branches do not converge on their own: the peer considers
    /// the session healthy and will not send a BUNDLE_REQUEST.
    DesyncDetected {
        /// The peer of the session.
        dest_hash: [u8; ADDRESS_LEN],
        /// The peer's MLS credential key.
        peer_credential_pk: Vec<u8>,
        /// This node's epoch of the session.
        own_epoch: u64,
        /// The epoch in the public header of the peer's last undecryptable message.
        peer_epoch: u64,
    },
    /// TASK-177: the peer sealed a new message under a generation we had
    /// opened — its state was rolled back, and every further message would
    /// reuse a message key. The session is already dropped here; the caller
    /// starts a new one.
    StaleSender {
        /// The peer whose session was dropped.
        dest_hash: [u8; ADDRESS_LEN],
    },
}

/// `A-S1-DRIFT-AUTHENTICATED-PATH`: how many failed decrypts in a row on an
/// Established session count as divergence rather than noise.
///
/// **This is a judgment, not a measurement.** A single miss can be normal: a duplicate
/// of a retransmit, a frame from an already-passed epoch, a race with a just-completed
/// rotate. Three in a row without a single success are no longer explained by these
/// causes, and the cost of an error the other way is high: the event leads to a dialog
/// offering to tear down the working session.
pub const DESYNC_DECRYPT_FAILURES: u32 = 3;

/// TASK-177: hashes of the latest opened app messages a session keeps, to
/// tell a copy of one (a retransmit after a lost ACK) from a new message a
/// rolled-back peer sealed under a spent generation. Both fail as
/// [`min_ratchet::DecryptFailure::Reused`]; only the copy matches a hash.
const OPENED_HASHES_KEPT: usize = 64;

/// Peek at the context byte of an incoming `DataPacket-over-Link` — is it a ratchet?
/// Mirror of `is_resource_context` in [`crate::resource_session`].
pub fn is_ratchet_context(ctx: u8) -> bool {
    ctx == CONTEXT_RATCHET
}

/// `PKT-F12-mtu-policy`: prefix of a Resource payload that carries
/// the 1-1 MLS ciphertext. Namespace neighbours: `0xC0` — offline envelope
/// (`min_crypto::propagation`), `0xC3`/`0xC4` — parts of a PQ bundle
/// (`min_ratchet::pq_bundle`).
///
/// Why have a tag at all: one Link carries more than one kind of cargo as Resources, and
/// an assembled resource is just bytes. But **the tag is not enough, and it already
/// cost a bug**: a signed LXMF starts with a random byte of `destination_hash`, so
/// "sniffing by the first byte" would send every 256th message to the wrong branch
/// (`BUG-ENVELOPE-PREFIX-COLLISION`). That is why demux on receive is decided by CONTEXT,
/// the Link carrying an established MLS session with this peer; the tag only confirms form.
/// `PKT-F21`: the measured CEILING of the MLS app-message overhead (`encrypt_app`)
/// over the open LXMF wire — i.e. how much longer the ciphertext is than the body.
///
/// The number is measured, not derived, and is held by the test
/// `secure_path_overhead_is_measured` (the layout of the 206 B total secure packet is there too:
/// Link header + envelope + these 145..146 B of MLS). The top of the range is taken:
/// it wobbles by 1 B with the length varint, and undershooting would turn the exact bound
/// into a rare false refusal.
///
/// The only reader is [`crate::sender::SECURE_RETRY_FRAME_MAX`]: a retry from the delivery tick
/// already gets the ciphertext, while "one packet or a Resource" was decided by the first send
/// on the open body.
pub const MLS_APP_OVERHEAD_MAX: usize = 146;

/// First byte of a Resource payload that [`wrap_secure_resource`] built: an
/// MLS ciphertext follows the version byte.
pub const SECURE_RESOURCE_PREFIX: u8 = 0xC5;

/// Version of the [`SECURE_RESOURCE_PREFIX`] wrapper. A version, not a flag:
/// a layout change bumps it, and an old receiver honestly fails to recognise the cargo
/// instead of half-parsing it.
pub const SECURE_RESOURCE_VER: u8 = 1;

/// Wrap the MLS ciphertext for sending as a Resource over a secure Link.
pub fn wrap_secure_resource(mls_ct: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(2 + mls_ct.len());
    out.push(SECURE_RESOURCE_PREFIX);
    out.push(SECURE_RESOURCE_VER);
    out.extend_from_slice(mls_ct);
    out
}

/// Inverse of [`wrap_secure_resource`]: `Some(mls_ct)` if the payload of the assembled
/// Resource is our wrapper. An empty body is rejected: an MLS ciphertext is never empty,
/// and `Some(&[])` would carry a known-dead cargo further down the path.
pub fn unwrap_secure_resource(raw: &[u8]) -> Option<&[u8]> {
    match raw {
        [SECURE_RESOURCE_PREFIX, SECURE_RESOURCE_VER, ct @ ..] if !ct.is_empty() => Some(ct),
        _ => None,
    }
}

/// `RELAY-DOES-NOT-CHECK-MTU` (R): the same trick as [`SECURE_RESOURCE_PREFIX`],
/// but for a handshake stage (`plain` = subtype-prefixed handshake-stream, see
/// [`min_ratchet::handshake`]), not for MLS app ciphertext. A separate tag —
/// demux on receive must not confuse a "handshake" with the "body of an already established
/// session": the first may have no `dest_for_link` yet.
pub const HANDSHAKE_RESOURCE_PREFIX: u8 = 0xC6;

/// Version of the [`HANDSHAKE_RESOURCE_PREFIX`] wrapper (see [`SECURE_RESOURCE_VER`]).
pub const HANDSHAKE_RESOURCE_VER: u8 = 1;

/// Wrap a handshake stage for sending as a Resource over a Link.
pub fn wrap_handshake_resource(plain: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(2 + plain.len());
    out.push(HANDSHAKE_RESOURCE_PREFIX);
    out.push(HANDSHAKE_RESOURCE_VER);
    out.extend_from_slice(plain);
    out
}

/// Inverse of [`wrap_handshake_resource`]. An empty payload is rejected for the same reason as
/// [`unwrap_secure_resource`]: `dispatch_handshake` never reads an empty
/// `plain`.
pub fn unwrap_handshake_resource(raw: &[u8]) -> Option<&[u8]> {
    match raw {
        [HANDSHAKE_RESOURCE_PREFIX, HANDSHAKE_RESOURCE_VER, plain @ ..] if !plain.is_empty() => {
            Some(plain)
        }
        _ => None,
    }
}

/// `RELAY-DOES-NOT-CHECK-MTU` (R): whether a raw marker
/// (`F_MLS_HANDSHAKE_RESOURCE_ANNOUNCE`) is needed before the Resource-ADV of this stage.
/// Only BUNDLE_REQUEST: the other stages answer something that
/// has already registered `dest_for_link` on the receiving side.
pub fn handshake_stage_needs_announce(plain: &[u8]) -> bool {
    plain.first() == Some(&HS_TYPE_BUNDLE_REQUEST)
}

/// WIRE-CRYPTO-2 S4: XChaCha20-Poly1305 AEAD wrapping of bytes for sending as
/// `RatchetAction::SendOnLink`. `dir` = `tx_dir` of OUR role in the Link (anti-
/// reflection); `wrapper_flags` (F_MLS_*) travel as a cleartext byte, authenticated as
/// AAD. Returns `encrypted_token` for `DataPacket::new_for_link`.
pub fn wrap_for_ratchet(
    plain: &[u8],
    link_id: &[u8; 16],
    dir: u8,
    wrapper_flags: u8,
    link_key: &[u8; 64],
) -> Vec<u8> {
    min_crypto::seal_link(link_key, link_id, dir, wrapper_flags, plain)
}

/// Mirror of [`wrap_for_ratchet`]: `open_link` → `(wrapper_flags, plain)`.
/// `dir` = the EXPECTED `tx_dir` of the PEER (= our `rx_dir`); substituting dir/flags/suite →
/// `AeadError` ⇒ `RatchetSessionError::Wrap`.
pub fn unwrap_ratchet(
    wrapped: &[u8],
    link_id: &[u8; 16],
    dir: u8,
    link_key: &[u8; 64],
) -> Result<(u8, Vec<u8>), RatchetSessionError> {
    min_crypto::open_link(link_key, link_id, dir, wrapped)
        .map_err(|e| RatchetSessionError::Wrap(e.to_string()))
}

/// Rotate-in-progress: the peer sent a BUNDLE_REQUEST while a live Established
/// session exists (it lost MLS state: reinstall / restore identity from backup).
/// Lives inside [`Entry::Established`] until a valid WELCOME; the old session
/// keeps working (anti-DoS: an unconfirmed bundle does not tear it down).
struct PendingRekey {
    handshake: HandshakeResponder,
    link_id: [u8; 16],
    started_at: Instant,
    /// SIM-FIND-4 (ratchet layer): hash of the BUNDLE_REQUEST plain that produced
    /// this rekey. A duplicate of the same bundle (flood copy) does NOT rebuild the
    /// handshake — it re-sends the stored RESPONSE (otherwise the initiator's WELCOME
    /// matches the first RESPONSE, while our state is already the second = divergence).
    bundle_hash: [u8; 32],
    /// RESPONSE_AND_KP plain for an idempotent re-send on a duplicate bundle.
    response_plain: Vec<u8>,
}

/// SIM-FIND-6: retransmit state of the WELCOME at the Established initiator. WELCOME
/// is not acked by the protocol — the plain is kept until the first incoming app message
/// from the peer (possible ONLY after an accepted WELCOME = implicit ack) or until
/// the attempts run out.
struct WelcomeRetx {
    plain: Vec<u8>,
    link_id: [u8; 16],
    last_sent: Instant,
    attempts: u32,
}

/// State of one 1:1 session with a specific peer.
enum Entry {
    /// Locally initiated handshake; waiting for the peer's LP (link not Established).
    PendingInitiator {
        handshake: HandshakeInitiator,
        link_id: Option<[u8; 16]>,
        started_at: Instant,
        /// SIM-FIND-6: BUNDLE_REQUEST plain after sending (`Some` = post-LP,
        /// BUNDLE went out; retransmit on backoff until a RESPONSE arrives).
        bundle_plain: Option<Vec<u8>>,
        /// When the last stage went to the wire (init/retransmit).
        last_hs_sent: Instant,
        /// Backoff retransmit counter of the current stage.
        hs_attempts: u32,
    },
    /// Locally as responder: processed a BUNDLE_REQUEST, sent
    /// RESPONSE_AND_KP, waiting for WELCOME.
    PendingResponder {
        handshake: HandshakeResponder,
        link_id: [u8; 16],
        started_at: Instant,
        /// SIM-FIND-4 (ratchet layer): see [`PendingRekey::bundle_hash`].
        bundle_hash: [u8; 32],
        /// See [`PendingRekey::response_plain`].
        response_plain: Vec<u8>,
        /// SIM-FIND-6: when the RESPONSE last went to the wire.
        last_hs_sent: Instant,
        /// SIM-FIND-6: backoff retransmit counter of the RESPONSE.
        hs_attempts: u32,
    },
    /// Established: encrypt/decrypt available.
    Established {
        session: Session,
        link_id: [u8; 16],
        /// Credential of the peer, pinned by identity binding at
        /// establishment. It also addresses the peer's `mls_state` row — it goes into
        /// `SessionDesyncDetected`, so the UI knows what to reset.
        peer_credential: Vec<u8>,
        /// A-S1-persist S3: monotonic version known to the store. On every
        /// state-mutating operation the registry calls `mls_state_save_cas` with
        /// `expected=persisted_version`; on success it increments.
        /// 0 = not persisted yet (after restore — > 0).
        ///
        /// TASK-261: `None` — the row version on disk has not been read yet. The new
        /// session continues the CAS chain of the peer's previous row, and the locked
        /// store does not give out its version; read on first write.
        persisted_version: Option<u64>,
        /// TASK-261: the in-RAM state has moved past the disk, because the locked
        /// store refused the write. Written by [`RatchetRegistry::persist_unsaved`]
        /// on unlock or by the first next write.
        unsaved: bool,
        /// Rotate-in-progress (see [`PendingRekey`]). `None` = normal mode.
        rekey: Option<Box<PendingRekey>>,
        /// SIM-FIND-6: see [`WelcomeRetx`]. `Some` only for the initiator right
        /// after sending WELCOME; reset by the first incoming app message
        /// from the peer or by exhausting the attempts.
        welcome_retx: Option<Box<WelcomeRetx>>,
        /// `A-S1-DRIFT-AUTHENTICATED-PATH`: how many app messages in a row did not
        /// decrypt on this session. Any success zeroes it.
        ///
        /// Lives only in RAM and deliberately is not carried in the snapshot: a restart reads
        /// the state from disk anew, and carrying the old suspicion through it would mean
        /// showing a dialog about something that may no longer be there.
        decrypt_failures: u32,
        /// TASK-177: [`OPENED_HASHES_KEPT`] latest opened app messages, by
        /// hash. RAM only: after a restart a copy of an earlier message reads
        /// as a stale sender and costs one new handshake.
        opened: VecDeque<[u8; 32]>,
    },
}

/// TASK-261: what [`RatchetRegistry::persist_after_op`] does when the store
/// is locked.
#[derive(Clone, Copy, PartialEq, Eq)]
enum OnLocked {
    /// Keep the state in RAM, mark it unsaved, report success.
    Defer,
    /// Return the store's refusal.
    Fail,
}

/// In-memory registry of secure sessions of this node. Keyed by peer LXMF dest_hash.
pub struct RatchetRegistry {
    entries: HashMap<[u8; ADDRESS_LEN], Entry>,
    /// link_id → peer LXMF dest_hash. Filled on on_link_established
    /// (initiator) or on decode of a BUNDLE_REQUEST (responder).
    /// `link_id → dest_hash`: key — link_id (16), value — address.
    link_to_dest: HashMap<[u8; LINK_ID_LEN], [u8; ADDRESS_LEN]>,
    /// Owner's LXMF dest_hash — needed for the concurrent-init tiebreak
    /// (lower-dest_hash-wins) and to embed into BUNDLE_REQUEST.
    my_dest_hash: [u8; ADDRESS_LEN],
    /// SIM-1 S1b: source of `started_at` for the pending TTL (`gc_expired`).
    /// Default = Real; node_loop injects ctx.clock via [`Self::set_clock`]
    /// (we do not widen the signatures of `start_initiator`/`on_link_message` — 17+
    /// call sites).
    clock: Clock,
    /// `COLD-START-STALL-UNDER-LOSS`: whether to drop a handshake right away once
    /// its stage has exhausted its retransmits, instead of sitting it out until
    /// [`RATCHET_PENDING_TTL`]. The switch exists for the counterfactual arm
    /// of the measurement (`SIM-AB-SPLIT-NO-CONFIG-LEVER`: the two arms must be selected
    /// by config, not by rebuilding).
    handshake_fail_fast: bool,
    /// `COLD-START-STALL-UNDER-LOSS`: delay before dropping after the stage is exhausted
    /// (`0` — drop immediately). Needed by the fake measurement arm and by slow channels
    /// where the peer's reply does not arrive within the stage window.
    hs_stage_grace: Duration,
    /// How many handshakes were dropped specifically on retransmit exhaustion. Without
    /// this counter the measurement arms are indistinguishable: both give "no session".
    hs_exhausted: u64,
    /// `RELAY-DOES-NOT-CHECK-MTU` (R): link_ids on which
    /// `F_MLS_HANDSHAKE_RESOURCE_ANNOUNCE` went out — on this Link we wait for
    /// the Resource-delivered BUNDLE_REQUEST, even while `dest_for_link` for it
    /// is still empty (demux in `recv_resource.rs`). One-shot record:
    /// removed in [`Self::on_resource_handshake_message`] and in
    /// [`Self::on_link_closed`] (the Link died before the transfer).
    expected_bundle_via_resource: HashSet<[u8; LINK_ID_LEN]>,
}

impl RatchetRegistry {
    /// An empty registry for the node whose LXMF destination is `my_dest_hash`.
    pub fn new(my_dest_hash: [u8; ADDRESS_LEN]) -> Self {
        Self {
            entries: HashMap::new(),
            link_to_dest: HashMap::new(),
            my_dest_hash,
            clock: Clock::real(),
            handshake_fail_fast: crate::config::DEFAULT_RATCHET_HANDSHAKE_FAIL_FAST,
            hs_stage_grace: Duration::from_secs(
                crate::config::DEFAULT_RATCHET_HANDSHAKE_STAGE_GRACE_SECS,
            ),
            hs_exhausted: 0,
            expected_bundle_via_resource: HashSet::new(),
        }
    }
}

/// **ONLY** a placeholder for `mem::take` (`node_loop` Group A collapse,
/// `crates/min-node/src/node.rs`) — temporarily take `RatchetRegistry` out of the
/// `NodeLoopState` field, hand the owned value to spawn_blocking and put it straight
/// back. The placeholder is never read, so a zero `my_dest_hash` is harmless —
/// `RatchetRegistry::new` does no I/O, cheap unlike `Store::default()` (which is more
/// costly — see min-store).
impl Default for RatchetRegistry {
    fn default() -> Self {
        Self::new([0u8; ADDRESS_LEN])
    }
}

impl RatchetRegistry {
    /// SIM-1 S1b: injection of the time source (node_loop, after construction).
    pub fn set_clock(&mut self, clock: Clock) {
        self.clock = clock;
    }

    /// `COLD-START-STALL-UNDER-LOSS`: enable/disable fail-fast (see the field).
    pub fn set_handshake_fail_fast(&mut self, on: bool) {
        self.handshake_fail_fast = on;
    }

    /// `COLD-START-STALL-UNDER-LOSS`: delay before dropping after the stage is exhausted.
    pub fn set_handshake_stage_grace(&mut self, grace: Duration) {
        self.hs_stage_grace = grace;
    }

    /// How many handshakes were dropped on retransmit exhaustion over the lifetime of the
    /// registry (metric `node.ratchet_hs_exhausted`).
    pub fn hs_exhausted(&self) -> u64 {
        self.hs_exhausted
    }

    /// `true` ⇒ there is an Established session with this peer.
    pub fn is_established(&self, peer_dest: &[u8; ADDRESS_LEN]) -> bool {
        matches!(self.entries.get(peer_dest), Some(Entry::Established { .. }))
    }

    /// MSGR-DELIVERY (SIM-FIND-8): `link_id` of the live Established session with the peer.
    /// The resend path needs it: it re-sends the STORED MLS frame instead of encrypting
    /// again (the body sits in a sealed column and is unavailable while the DEK is locked) —
    /// so `link_id` cannot be taken from `encrypt_app`, as the ordinary
    /// send path does. `None` for Pending / no session.
    pub fn established_link_id(&self, peer_dest: &[u8; ADDRESS_LEN]) -> Option<[u8; LINK_ID_LEN]> {
        match self.entries.get(peer_dest) {
            Some(Entry::Established { link_id, .. }) => Some(*link_id),
            _ => None,
        }
    }

    /// Contact-delete S2: drop **all** in-memory session state with the peer
    /// (Pending / PendingResponder / Established) + the associated `link_id`-
    /// mappings. Returns `true` if anything was removed. Idempotent.
    /// `mls_state` in the Store is NOT touched — it is a separate slice
    /// (ResetRatchet) or part of Store::forget_contact.
    pub fn remove(&mut self, peer_dest: &[u8; ADDRESS_LEN]) -> bool {
        let had_entry = self.entries.remove(peer_dest).is_some();
        // link_to_dest may have several link_id's for one peer
        // (historical Pendings); clean them all.
        let links_before = self.link_to_dest.len();
        self.link_to_dest.retain(|_, dest| dest != peer_dest);
        let had_links = self.link_to_dest.len() < links_before;
        had_entry || had_links
    }

    /// `Some(dest_hash)` if an associated peer exists for `link_id`
    /// (initiator side after LP, responder side after BUNDLE_REQUEST).
    pub fn dest_for_link(&self, link_id: &[u8; LINK_ID_LEN]) -> Option<[u8; ADDRESS_LEN]> {
        self.link_to_dest.get(link_id).copied()
    }

    /// `RELAY-DOES-NOT-CHECK-MTU` (R): the demux gate of `recv_resource.rs` for
    /// the Resource-delivered handshake stage — a mirror of `state.bundle_pulls`
    /// from ANNOUNCE-A3b, generalized to both sides of the Link. `true` if this
    /// `link_id` is already bound to a peer (RESPONSE_AND_KP/WELCOME answer
    /// something that they themselves opened), or it got the raw marker
    /// `F_MLS_HANDSHAKE_RESOURCE_ANNOUNCE` (the first BUNDLE_REQUEST — before
    /// the addressee's `dest_for_link` exists yet). The tag `0xC6` only confirms the shape:
    /// a tag without context is not a demux (`BUG-ENVELOPE-PREFIX-COLLISION`).
    pub fn accepts_resource_handshake(&self, link_id: &[u8; LINK_ID_LEN]) -> bool {
        self.dest_for_link(link_id).is_some() || self.expected_bundle_via_resource.contains(link_id)
    }

    /// §16.5 D5: the chat Link of a pre-LP initiator is proved and starts its
    /// upgrade, which has a deadline of its own (`LINK_PQ_UPGRADE_DEADLINE`).
    /// The pending TTL does not count the upgrade: in a busy medium LR phase
    /// and upgrade together outlived it, and the upgraded Link found no
    /// initiator to start the BUNDLE from. Nor does it run alongside it: two
    /// equal windows from the same instant let the sweep win the race and
    /// name a handshake timeout where the upgrade failed. The window resumes
    /// after the upgrade deadline; the BUNDLE restarts it anyway.
    pub fn note_link_proved(&mut self, peer_dest: &[u8; ADDRESS_LEN]) {
        if let Some(Entry::PendingInitiator {
            link_id: None,
            started_at,
            ..
        }) = self.entries.get_mut(peer_dest)
        {
            *started_at = self.clock.now() + min_ratchet::link_upgrade::LINK_PQ_UPGRADE_DEADLINE;
        }
    }

    /// SIM-FIND-9: remove an orphaned pre-LP `PendingInitiator` (`link_id:
    /// None`). Orphaned = its LR died by `RATCHET_LINK_TTL` (the caller
    /// checked that the `pending_ratchet_links` entry for the peer was removed ⇒ no one
    /// physically can process the LP), while the Pending blocked `start_initiator`
    /// ("handshake already in Pending") until the 30s gc — new establish attempts
    /// failed for nothing. Post-LP (`link_id: Some`, BUNDLE in flight), Responder and
    /// Established are NOT touched. Returns `true` if removed.
    pub fn clear_orphaned_initiator(&mut self, peer_dest: &[u8; ADDRESS_LEN]) -> bool {
        if matches!(
            self.entries.get(peer_dest),
            Some(Entry::PendingInitiator { link_id: None, .. })
        ) {
            self.entries.remove(peer_dest);
            return true;
        }
        false
    }

    /// ANNOUNCE-A4 (answering side): remove the `PendingResponder` created by the
    /// peer's `BUNDLE_REQUEST`, whose identity we cannot verify yet.
    ///
    /// BUNDLE_REQUEST is the first moment we learn the counterpart's ADDRESS (the Link
    /// level knows only the ephemeral key). If the PQ key of this address is
    /// unknown to us, there is nothing to verify its messages' signature with: `lxmf_source_hash`
    /// is derived from the full identity, and a core-only one cannot be recomputed — and
    /// every message would arrive unverified, i.e. with a truncated
    /// SEC-5 body. So we do not start the session until we fetch the bundle.
    ///
    /// We drop the state, not "defer": a BUNDLE_REQUEST repeat arrives in a second
    /// (SIM-FIND-6) and finds us ready, and
    /// idempotency of duplicates (SIM-FIND-4) treats it as fresh. `Established`
    /// and `PendingInitiator` are NOT touched — a live session is not
    /// cancelled by a missing bundle. Returns `true` if the state was dropped.
    pub fn drop_pending_responder(&mut self, peer_dest: &[u8; ADDRESS_LEN]) -> bool {
        if !matches!(
            self.entries.get(peer_dest),
            Some(Entry::PendingResponder { .. })
        ) {
            return false;
        }
        self.entries.remove(peer_dest);
        self.link_to_dest.retain(|_, dest| dest != peer_dest);
        true
    }

    /// The caller invokes it on `NodeCommand::EstablishSecureSession`.
    /// `Err` — only a real refusal (`Identity::from_min_identity`);
    /// a repeat call while a handshake is alive — [`StartInitiator::AlreadyInFlight`].
    pub fn start_initiator(
        &mut self,
        peer_dest_hash: [u8; ADDRESS_LEN],
        me: &PrivateIdentity,
    ) -> Result<StartInitiator, RatchetSessionError> {
        if matches!(
            self.entries.get(&peer_dest_hash),
            Some(Entry::PendingInitiator { .. } | Entry::PendingResponder { .. })
        ) {
            return Ok(StartInitiator::AlreadyInFlight);
        }
        let identity = Identity::from_min_identity(me)?;
        let hs = HandshakeInitiator::new(identity, self.my_dest_hash);
        self.entries.insert(
            peer_dest_hash,
            Entry::PendingInitiator {
                handshake: hs,
                link_id: None,
                started_at: self.clock.now(),
                bundle_plain: None,
                last_hs_sent: self.clock.now(),
                hs_attempts: 0,
            },
        );
        Ok(StartInitiator::Started)
    }

    /// LP arrived for a PendingInitiator. We send BUNDLE_REQUEST over the Link.
    pub fn on_link_established_as_initiator(
        &mut self,
        peer_dest_hash: [u8; ADDRESS_LEN],
        link_id: [u8; 16],
    ) -> Result<Vec<RatchetAction>, RatchetSessionError> {
        let entry = self.entries.get_mut(&peer_dest_hash).ok_or_else(|| {
            RatchetSessionError::Registry(format!(
                "no PendingInitiator for {}",
                hex::encode(peer_dest_hash)
            ))
        })?;
        let Entry::PendingInitiator {
            handshake,
            link_id: link_id_slot,
            started_at,
            bundle_plain,
            last_hs_sent,
            hs_attempts,
        } = entry
        else {
            return Err(RatchetSessionError::Registry(
                "expected PendingInitiator".into(),
            ));
        };
        let plain = handshake.start()?;
        *link_id_slot = Some(link_id);
        // §16.5 D5: the handshake starts now; the upgrade before it had a
        // deadline of its own (see `note_link_proved`).
        *started_at = self.clock.now();
        // SIM-FIND-6: BUNDLE went out — enable the stage's backoff retransmit.
        *bundle_plain = Some(plain.clone());
        *last_hs_sent = self.clock.now();
        *hs_attempts = 0;
        self.link_to_dest.insert(link_id, peer_dest_hash);
        Ok(vec![RatchetAction::SendOnLink {
            link_id,
            wrapper_flags: F_MLS_HANDSHAKE,
            plain,
        }])
    }

    /// Driver for an incoming `DataPacket-over-Link` with `ctx=CONTEXT_RATCHET`.
    /// `peer_pub_lookup` — fn `peer_dest_hash → Ed25519 long-term pubkey 32B`
    /// (the caller passes a closure over PathTable). `me` is needed for
    /// `Identity::from_min_identity` when creating a PendingResponder.
    #[allow(clippy::too_many_arguments)]
    pub fn on_link_message(
        &mut self,
        link_id: [u8; 16],
        link_key: impl Into<zeroize::Zeroizing<[u8; 64]>>,
        peer_dir: u8,
        wrapped: &[u8],
        link_peer: Option<[u8; ADDRESS_LEN]>,
        me: &PrivateIdentity,
        peer_pub_lookup: impl Fn(&[u8; ADDRESS_LEN]) -> Option<[u8; 32]>,
        store: &mut min_store::Store,
    ) -> Result<Vec<RatchetAction>, RatchetSessionError> {
        // S4: `peer_dir` = the PEER's expected tx_dir (= our rx_dir; the caller derives it from
        // the session's link_state::LinkRole). Anti-reflection: our packet reflected back
        // carries our tx_dir ≠ peer_dir → the AEAD tag will not match.
        let link_key = link_key.into();
        let (flags, plain) = unwrap_ratchet(wrapped, &link_id, peer_dir, &link_key)?;
        // `RELAY-DOES-NOT-CHECK-MTU` (R): the raw marker before the Resource-ADV of the
        // BUNDLE_REQUEST — empty `plain` deliberately (see the flag), so it is
        // checked BEFORE the common "plain is empty" guard.
        if flags & F_MLS_HANDSHAKE_RESOURCE_ANNOUNCE != 0 {
            self.expected_bundle_via_resource.insert(link_id);
            return Ok(vec![]);
        }
        if plain.is_empty() {
            return Err(RatchetSessionError::Wrap("ratchet plain is empty".into()));
        }
        if flags & F_MLS_HANDSHAKE != 0 {
            self.dispatch_handshake(link_id, &plain, link_peer, me, &peer_pub_lookup, store)
        } else if flags & F_MLS_APP_MESSAGE != 0 {
            self.dispatch_app(link_id, &plain, store)
        } else {
            Err(RatchetSessionError::Wrap(format!(
                "wrapper flags 0x{:02X} without MLS flag",
                flags
            )))
        }
    }

    /// `PKT-F12-mtu-policy`: the same app message, but arrived as a **Resource**,
    /// not as a single packet. The outer Link layer and the wrapper
    /// [`unwrap_secure_resource`] are stripped by the caller, so here it is straight
    /// the MLS ciphertext, and from there it goes into the SAME `dispatch_app` as the
    /// single-packet path: one place where the ratchet advances and is persisted.
    ///
    /// The contextual half of demux also lives here: `dispatch_app` finds the session
    /// by `link_id`; with no MLS session on this Link there is nothing to decrypt with —
    /// so an "accidentally matching tag" does not get past this point.
    /// (`tag_alone_is_not_a_discriminator_context_is`).
    pub fn on_resource_app_message(
        &mut self,
        link_id: [u8; 16],
        mls_ct: &[u8],
        store: &mut min_store::Store,
    ) -> Result<Vec<RatchetAction>, RatchetSessionError> {
        if mls_ct.is_empty() {
            return Err(RatchetSessionError::Wrap("resource-app ct is empty".into()));
        }
        self.dispatch_app(link_id, mls_ct, store)
    }

    /// `RELAY-DOES-NOT-CHECK-MTU` (R): mirror [`Self::on_resource_app_message`]
    /// for handshake stages — the same economy: the outer Link layer and
    /// [`unwrap_handshake_resource`] are stripped by the caller, and from there — the SAME
    /// `dispatch_handshake` as the single-packet path (persist, dedup,
    /// concurrent-init tiebreak — all in one place). It clears the
    /// `expected_bundle_via_resource` marker unconditionally (one-shot —
    /// a re-send either will not be needed, or will get a fresh marker).
    pub fn on_resource_handshake_message(
        &mut self,
        link_id: [u8; 16],
        plain: &[u8],
        link_peer: Option<[u8; ADDRESS_LEN]>,
        me: &PrivateIdentity,
        peer_pub_lookup: impl Fn(&[u8; ADDRESS_LEN]) -> Option<[u8; 32]>,
        store: &mut min_store::Store,
    ) -> Result<Vec<RatchetAction>, RatchetSessionError> {
        self.expected_bundle_via_resource.remove(&link_id);
        if plain.is_empty() {
            return Err(RatchetSessionError::Wrap(
                "resource-handshake plain is empty".into(),
            ));
        }
        self.dispatch_handshake(link_id, plain, link_peer, me, &peer_pub_lookup, store)
    }

    /// A-S1-persist S3: snapshot of the Established session into the store. CAS-save with
    /// expected=persisted_version → protection against rollback. On success updates
    /// persisted_version. On save failure → propagated up; the caller returns
    /// Err and does NOT broadcast the action (save-before-send invariant).
    ///
    /// A-S1-RESTORE-SCAN-PREAUTH: alongside the blob its `StateFingerprint` is written —
    /// by it the responder finds the session under the restore-LR
    /// in one indexed SELECT instead of scanning the table and decrypting
    /// every row. Write-through here, at the single persist point
    /// of an established session: the index cannot lag the blob, because
    /// it is written in the same transaction.
    ///
    /// TASK-261: with [`OnLocked::Defer`] a locked store is not an error —
    /// RAM stays authoritative and the entry is marked unsaved. Sending
    /// passes [`OnLocked::Fail`]: a ciphertext out before its state is on
    /// disk lets a restart encrypt again under the same message key.
    fn persist_after_op(
        &mut self,
        peer_dest: &[u8; ADDRESS_LEN],
        store: &mut min_store::Store,
        on_locked: OnLocked,
    ) -> Result<(), RatchetSessionError> {
        let entry = self.entries.get_mut(peer_dest).ok_or_else(|| {
            RatchetSessionError::Registry(format!(
                "persist_after_op: no entry for {}",
                hex::encode(peer_dest)
            ))
        })?;
        let Entry::Established {
            session,
            persisted_version,
            unsaved,
            ..
        } = entry
        else {
            return Err(RatchetSessionError::Registry(
                "persist_after_op: not Established".into(),
            ));
        };
        let defer = |unsaved: &mut bool, e: &min_store::StoreError| {
            let deferred =
                matches!(e, min_store::StoreError::Locked) && on_locked == OnLocked::Defer;
            *unsaved |= deferred;
            deferred
        };
        let expected = match *persisted_version {
            Some(v) => v,
            None => match store.mls_state_load(peer_dest) {
                Ok(row) => *persisted_version.insert(row.map_or(0, |r| r.version)),
                Err(e) if defer(unsaved, &e) => return Ok(()),
                Err(e) => return Err(RatchetSessionError::Store(format!("mls_state_load: {e}"))),
            },
        };
        let fp = session.state_fingerprint();
        let blob = session.snapshot().map_err(RatchetSessionError::from)?;
        match store.mls_state_save_cas(
            peer_dest,
            &blob,
            expected,
            Some(min_store::mls_state::MlsStateIndex {
                epoch: fp.epoch,
                fingerprint: fp.fingerprint,
            }),
        ) {
            Ok(new_version) => {
                *persisted_version = Some(new_version);
                *unsaved = false;
                Ok(())
            }
            Err(e) if defer(unsaved, &e) => Ok(()),
            Err(e) => Err(RatchetSessionError::Store(format!(
                "mls_state_save_cas: {e}"
            ))),
        }
    }

    /// TASK-261: writes every session a locked store refused. The node
    /// calls this on `DekUnlock`. Returns how many sessions reached the
    /// disk; one the store still refuses stays unsaved for the next try.
    pub fn persist_unsaved(&mut self, store: &mut min_store::Store) -> usize {
        let unsaved: Vec<[u8; ADDRESS_LEN]> = self
            .entries
            .iter()
            .filter(|(_, e)| matches!(e, Entry::Established { unsaved: true, .. }))
            .map(|(dest, _)| *dest)
            .collect();
        let mut saved = 0usize;
        for dest in unsaved {
            match self.persist_after_op(&dest, store, OnLocked::Fail) {
                Ok(()) => saved += 1,
                Err(e) => tracing::warn!(peer = %hex::encode(dest), error = %e,
                    "RATCHET unlock: unsaved session not written"),
            }
        }
        saved
    }

    fn dispatch_handshake(
        &mut self,
        link_id: [u8; 16],
        plain: &[u8],
        link_peer: Option<[u8; ADDRESS_LEN]>,
        me: &PrivateIdentity,
        peer_pub_lookup: &impl Fn(&[u8; ADDRESS_LEN]) -> Option<[u8; 32]>,
        store: &mut min_store::Store,
    ) -> Result<Vec<RatchetAction>, RatchetSessionError> {
        let subtype = plain[0];
        match subtype {
            HS_TYPE_BUNDLE_REQUEST => {
                if plain.len() < 1 + INITIATOR_DEST_HASH_LEN {
                    return Err(RatchetSessionError::Wrap(
                        "BUNDLE_REQUEST: truncated".into(),
                    ));
                }
                let mut peer_dest = [0u8; ADDRESS_LEN];
                peer_dest.copy_from_slice(&plain[1..1 + INITIATOR_DEST_HASH_LEN]);
                // `BUNDLE-REQUEST-PEER-DEST-UNBOUND`: every slot below is
                // keyed by `peer_dest`, so a Link peer naming someone else
                // would replace that peer's pending handshake or rekey. The
                // claim must be the address the Link's upgrade proved.
                if link_peer != Some(peer_dest) {
                    return Err(RatchetSessionError::Wrap(format!(
                        "BUNDLE_REQUEST: peer_dest {} is not the Link's proven peer",
                        hex::encode(peer_dest)
                    )));
                }
                // SIM-FIND-4 (ratchet layer): a duplicate of the same BUNDLE_REQUEST
                // (flood in the loop topology: direct copy + relay) must NOT
                // rebuild the HandshakeResponder — a second RESPONSE with new
                // keys permanently diverges from the initiator's WELCOME
                // (it matches the first RESPONSE). Idempotently re-send the
                // stored RESPONSE.
                let bundle_hash = min_identity::full_hash(plain);
                match self.entries.get(&peer_dest) {
                    Some(Entry::PendingResponder {
                        bundle_hash: bh,
                        response_plain,
                        link_id: pending_lid,
                        ..
                    }) if *bh == bundle_hash => {
                        return Ok(vec![RatchetAction::SendOnLink {
                            link_id: *pending_lid,
                            wrapper_flags: F_MLS_HANDSHAKE,
                            plain: response_plain.clone(),
                        }]);
                    }
                    Some(Entry::Established {
                        rekey: Some(rk), ..
                    }) if rk.bundle_hash == bundle_hash => {
                        return Ok(vec![RatchetAction::SendOnLink {
                            link_id: rk.link_id,
                            wrapper_flags: F_MLS_HANDSHAKE,
                            plain: rk.response_plain.clone(),
                        }]);
                    }
                    _ => {}
                }
                // Concurrent-init tiebreak: lower-dest_hash-wins.
                if matches!(
                    self.entries.get(&peer_dest),
                    Some(Entry::PendingInitiator { .. })
                ) {
                    if self.my_dest_hash < peer_dest {
                        // My Initiator wins — ignore the foreign bundle.
                        return Ok(vec![]);
                    }
                    // Otherwise — drop our own PendingInitiator, transition to Responder.
                    if let Some(Entry::PendingInitiator {
                        link_id: Some(lid), ..
                    }) = self.entries.remove(&peer_dest)
                    {
                        self.link_to_dest.remove(&lid);
                    }
                }
                // Rotate: Established +
                // a new BUNDLE_REQUEST ⇒ the peer lost its MLS state (with a live
                // snapshot it would take the restore-LR fast path). We open a
                // rekey slot; the old session keeps working until a valid WELCOME
                // (anti-DoS: a spoofed bundle does not tear down the working session).
                if let Some(Entry::Established {
                    rekey,
                    link_id: est_lid,
                    ..
                }) = self.entries.get_mut(&peer_dest)
                {
                    let identity = Identity::from_min_identity(me)?;
                    let mut responder = HandshakeResponder::new(identity);
                    let (got_peer_dest, response_plain) = responder.on_bundle_request(plain)?;
                    if got_peer_dest != peer_dest {
                        return Err(RatchetSessionError::Wrap(
                            "BUNDLE_REQUEST peer_dest mismatch (internal invariant)".into(),
                        ));
                    }
                    // Last-writer-wins (mirror of the re-bundle rebind in the Pending-
                    // Responder path): an unfinished previous rekey is replaced, and
                    // its link mapping is cleaned up (if it does not share the link
                    // with the session).
                    let est_lid = *est_lid;
                    if let Some(old) = rekey.take() {
                        if old.link_id != link_id && old.link_id != est_lid {
                            self.link_to_dest.remove(&old.link_id);
                        }
                    }
                    *rekey = Some(Box::new(PendingRekey {
                        handshake: responder,
                        link_id,
                        started_at: self.clock.now(),
                        bundle_hash,
                        response_plain: response_plain.clone(),
                    }));
                    self.link_to_dest.insert(link_id, peer_dest);
                    return Ok(vec![RatchetAction::SendOnLink {
                        link_id,
                        wrapper_flags: F_MLS_HANDSHAKE,
                        plain: response_plain,
                    }]);
                }
                let identity = Identity::from_min_identity(me)?;
                let mut responder = HandshakeResponder::new(identity);
                let (got_peer_dest, response_plain) = responder.on_bundle_request(plain)?;
                if got_peer_dest != peer_dest {
                    return Err(RatchetSessionError::Wrap(
                        "BUNDLE_REQUEST peer_dest mismatch (internal invariant)".into(),
                    ));
                }
                self.entries.insert(
                    peer_dest,
                    Entry::PendingResponder {
                        handshake: responder,
                        link_id,
                        started_at: self.clock.now(),
                        bundle_hash,
                        response_plain: response_plain.clone(),
                        last_hs_sent: self.clock.now(),
                        hs_attempts: 0,
                    },
                );
                self.link_to_dest.insert(link_id, peer_dest);
                Ok(vec![RatchetAction::SendOnLink {
                    link_id,
                    wrapper_flags: F_MLS_HANDSHAKE,
                    plain: response_plain,
                }])
            }
            HS_TYPE_RESPONSE_AND_KP => {
                let peer_dest = *self.link_to_dest.get(&link_id).ok_or_else(|| {
                    RatchetSessionError::Registry(format!(
                        "RESPONSE_AND_KP for unknown link_id {}",
                        hex::encode(link_id)
                    ))
                })?;
                // SIM-FIND-6: a duplicate RESPONSE at an Established initiator with an
                // unconfirmed WELCOME = direct evidence that "the peer did not
                // receive the WELCOME" (the responder retransmits RESPONSE while it
                // waits) — an immediate re-send of WELCOME instead of a stray Err.
                if let Some(Entry::Established {
                    welcome_retx: Some(w),
                    ..
                }) = self.entries.get_mut(&peer_dest)
                {
                    if w.link_id == link_id && w.attempts < HS_RETRANSMIT_MAX_ATTEMPTS {
                        w.attempts += 1;
                        w.last_sent = self.clock.now();
                        return Ok(vec![RatchetAction::SendOnLink {
                            link_id,
                            wrapper_flags: F_MLS_HANDSHAKE,
                            plain: w.plain.clone(),
                        }]);
                    }
                }
                let entry = self.entries.remove(&peer_dest).ok_or_else(|| {
                    RatchetSessionError::Registry("RESPONSE_AND_KP: no entry".into())
                })?;
                let Entry::PendingInitiator { mut handshake, .. } = entry else {
                    // Stray message: put the entry back in place, do NOT drop it
                    // (for Established a silent drop = session loss).
                    self.entries.insert(peer_dest, entry);
                    return Err(RatchetSessionError::Registry(
                        "RESPONSE_AND_KP: expected PendingInitiator".into(),
                    ));
                };
                let welcome_plain = handshake.on_response(plain)?;
                let session = handshake.into_session().ok_or_else(|| {
                    RatchetSessionError::Ratchet("session not Established after on_response".into())
                })?;
                match check_identity_binding(&session, &peer_dest, peer_pub_lookup) {
                    Ok(peer_cred) => {
                        self.entries.insert(
                            peer_dest,
                            Entry::Established {
                                session,
                                link_id,
                                peer_credential: peer_cred,
                                // Existing row (e.g. a broken snapshot →
                                // vanilla handshake) is legitimately replaced —
                                // the CAS chain continues from its version.
                                persisted_version: None,
                                unsaved: false,
                                rekey: None,
                                // SIM-FIND-6: WELCOME without ack — keep it for
                                // backoff retransmit until the first app message from
                                // the peer (implicit ack).
                                welcome_retx: Some(Box::new(WelcomeRetx {
                                    plain: welcome_plain.clone(),
                                    link_id,
                                    last_sent: self.clock.now(),
                                    attempts: 0,
                                })),
                                decrypt_failures: 0,
                                opened: VecDeque::new(),
                            },
                        );
                        // A-S1-persist S3: save-before-emit. First snapshot
                        // into the store, then return the actions to the caller (only
                        // then does WELCOME go onto the wire).
                        self.persist_after_op(&peer_dest, store, OnLocked::Defer)?;
                        Ok(vec![
                            RatchetAction::SendOnLink {
                                link_id,
                                wrapper_flags: F_MLS_HANDSHAKE,
                                plain: welcome_plain,
                            },
                            RatchetAction::Established {
                                dest_hash: peer_dest,
                                role: LinkRole::Initiator,
                            },
                        ])
                    }
                    Err(reason) => {
                        self.link_to_dest.remove(&link_id);
                        Ok(vec![RatchetAction::Failed {
                            dest_hash: peer_dest,
                            reason,
                        }])
                    }
                }
            }
            HS_TYPE_WELCOME => {
                let peer_dest = *self.link_to_dest.get(&link_id).ok_or_else(|| {
                    RatchetSessionError::Registry(format!(
                        "WELCOME for unknown link_id {}",
                        hex::encode(link_id)
                    ))
                })?;
                // WELCOME completes the rotate,
                // if the rekey slot of the Established entry waits on this link.
                if matches!(
                    self.entries.get(&peer_dest),
                    Some(Entry::Established { rekey: Some(rk), .. }) if rk.link_id == link_id
                ) {
                    return self.complete_rekey(peer_dest, plain, peer_pub_lookup, store);
                }
                let entry = self
                    .entries
                    .remove(&peer_dest)
                    .ok_or_else(|| RatchetSessionError::Registry("WELCOME: no entry".into()))?;
                let Entry::PendingResponder {
                    mut handshake,
                    link_id: lid,
                    ..
                } = entry
                else {
                    // Stray WELCOME (e.g. the rekey slot is already gc-removed): put the
                    // entry back in place, do NOT drop the live Established session.
                    self.entries.insert(peer_dest, entry);
                    return Err(RatchetSessionError::Registry(
                        "WELCOME: expected PendingResponder".into(),
                    ));
                };
                handshake.on_welcome(plain)?;
                let session = handshake.into_session().ok_or_else(|| {
                    RatchetSessionError::Ratchet("session not Established after on_welcome".into())
                })?;
                match check_identity_binding(&session, &peer_dest, peer_pub_lookup) {
                    Ok(peer_cred) => {
                        self.entries.insert(
                            peer_dest,
                            Entry::Established {
                                session,
                                link_id: lid,
                                peer_credential: peer_cred,
                                // Existing row (our restart + peer re-
                                // bundle before restore) is legitimately replaced —
                                // the CAS chain continues from its version.
                                persisted_version: None,
                                unsaved: false,
                                rekey: None,
                                welcome_retx: None,
                                decrypt_failures: 0,
                                opened: VecDeque::new(),
                            },
                        );
                        self.persist_after_op(&peer_dest, store, OnLocked::Defer)?;
                        Ok(vec![RatchetAction::Established {
                            dest_hash: peer_dest,
                            role: LinkRole::Responder,
                        }])
                    }
                    Err(reason) => {
                        self.link_to_dest.remove(&link_id);
                        Ok(vec![RatchetAction::Failed {
                            dest_hash: peer_dest,
                            reason,
                        }])
                    }
                }
            }
            other => Err(RatchetSessionError::Wrap(format!(
                "unknown handshake subtype 0x{:02X}",
                other
            ))),
        }
    }

    /// Completing the rotate — a WELCOME arrived
    /// on the rekey slot's link. Identity binding passed ⇒ the Established is replaced by a
    /// new session (the version chain continues from the store row); did not pass ⇒
    /// the rekey slot is dropped, the OLD session is untouched, `Err` (the MITM signal goes into
    /// the caller's tracing; a `Failed` event would be false for the UI — the session is alive).
    fn complete_rekey(
        &mut self,
        peer_dest: [u8; ADDRESS_LEN],
        plain: &[u8],
        peer_pub_lookup: &impl Fn(&[u8; ADDRESS_LEN]) -> Option<[u8; 32]>,
        store: &mut min_store::Store,
    ) -> Result<Vec<RatchetAction>, RatchetSessionError> {
        let Some(Entry::Established {
            rekey,
            link_id: est_lid,
            ..
        }) = self.entries.get_mut(&peer_dest)
        else {
            return Err(RatchetSessionError::Registry(
                "complete_rekey: expected Established with rekey slot".into(),
            ));
        };
        let est_lid = *est_lid;
        let Some(rk) = rekey.take() else {
            return Err(RatchetSessionError::Registry(
                "complete_rekey: rekey slot is empty".into(),
            ));
        };
        let PendingRekey {
            mut handshake,
            link_id: rk_lid,
            ..
        } = *rk;
        // Errors below (on_welcome/into_session) ⇒ the slot is already dropped, the old
        // session untouched; the peer re-initiates with a fresh BUNDLE_REQUEST.
        handshake.on_welcome(plain)?;
        let session = handshake.into_session().ok_or_else(|| {
            RatchetSessionError::Ratchet("session not Established after on_welcome".into())
        })?;
        match check_identity_binding(&session, &peer_dest, peer_pub_lookup) {
            Ok(peer_cred) => {
                self.entries.insert(
                    peer_dest,
                    Entry::Established {
                        session,
                        link_id: rk_lid,
                        peer_credential: peer_cred,
                        persisted_version: None,
                        unsaved: false,
                        rekey: None,
                        welcome_retx: None,
                        decrypt_failures: 0,
                        opened: VecDeque::new(),
                    },
                );
                self.persist_after_op(&peer_dest, store, OnLocked::Defer)?;
                // MSGR-DELIVERY: the caller clears stale retry frames on
                // `RatchetAction::Established` — one point for both rotate and the
                // ordinary (re)establishment of a session.
                Ok(vec![RatchetAction::Established {
                    dest_hash: peer_dest,
                    role: LinkRole::Responder,
                }])
            }
            Err(reason) => {
                if rk_lid != est_lid {
                    self.link_to_dest.remove(&rk_lid);
                }
                Err(RatchetSessionError::Registry(format!(
                    "rekey identity-binding: {reason} (existing session kept)"
                )))
            }
        }
    }

    fn dispatch_app(
        &mut self,
        link_id: [u8; 16],
        plain: &[u8],
        store: &mut min_store::Store,
    ) -> Result<Vec<RatchetAction>, RatchetSessionError> {
        let peer_dest = *self.link_to_dest.get(&link_id).ok_or_else(|| {
            RatchetSessionError::Registry(format!(
                "app msg for unknown link_id {}",
                hex::encode(link_id)
            ))
        })?;
        let entry = self
            .entries
            .get_mut(&peer_dest)
            .ok_or_else(|| RatchetSessionError::Registry("app msg: no entry".into()))?;
        let Entry::Established {
            session,
            link_id: est_link_id,
            welcome_retx,
            peer_credential,
            decrypt_failures,
            opened,
            ..
        } = entry
        else {
            return Err(RatchetSessionError::Registry(
                "app msg on non-Established session".into(),
            ));
        };
        // `RATCHET-LINK-BINDS-TO-CLAIMED-DEST`: the binding in `link_to_dest` is also created
        // by BUNDLE_REQUEST, which carries the counterpart's address in plain
        // text and is signed by nothing — so a foreign link can point at
        // Alice's record. The session lives on ONE link (`est_link_id`), and
        // its counterpart by definition speaks over it. A frame from any other
        // link is neither a divergence nor a message from Alice; to count it as
        // one or the other would hand a stranger the right to a false MITM alarm
        // about an innocent party. The same discriminator `est_lid != link_id` is already in
        // `on_link_closed`.
        if *est_link_id != link_id {
            return Err(RatchetSessionError::Registry(format!(
                "app msg for link_id {}, which the session is not bound to",
                hex::encode(link_id)
            )));
        }
        let pt = match session.decrypt(plain) {
            Ok(pt) => pt,
            // TASK-177: a spent generation. A copy of an opened message is
            // neither a desync nor a rollback; another message is a rollback.
            Err(e @ RatchetError::Decrypt(min_ratchet::DecryptFailure::Reused)) => {
                if opened.contains(&min_identity::full_hash(plain)) {
                    return Err(e.into());
                }
                self.remove(&peer_dest);
                return Ok(vec![RatchetAction::StaleSender {
                    dest_hash: peer_dest,
                }]);
            }
            Err(e) => {
                // `A-S1-DRIFT-AUTHENTICATED-PATH`. We count only PARSEABLE
                // MLS messages: junk on the link is not a divergence, and inflating
                // the counter with it would mean raising a dialog over a
                // broken frame. The sender's epoch is taken from the public header —
                // there is nothing to decrypt it with, and without it the diagnosis "the epochs
                // diverged" is indistinguishable from "same epoch, different state".
                let Ok(peer_epoch) = min_ratchet::peek_epoch(plain) else {
                    return Err(e.into());
                };
                *decrypt_failures = decrypt_failures.saturating_add(1);
                // One desync, one event: the count stops at the threshold
                // and only a successful decrypt starts it over, so a stream
                // of undecryptable messages after it raises nothing more on
                // the reliable lane (`RELIABLE-LANE-REMOTE-SITES-REST`).
                if *decrypt_failures != DESYNC_DECRYPT_FAILURES {
                    return Err(e.into());
                }
                return Ok(vec![RatchetAction::DesyncDetected {
                    dest_hash: peer_dest,
                    peer_credential_pk: peer_credential.clone(),
                    own_epoch: session.current_epoch(),
                    peer_epoch,
                }]);
            }
        };
        // SIM-FIND-6: a successful decrypt = the peer has a session ⇒ WELCOME
        // delivered (implicit ack) — the retransmit is no longer needed.
        *welcome_retx = None;
        // A success clears the suspicion entirely: divergence means that NOT ONE
        // message opens, not "we sometimes missed".
        *decrypt_failures = 0;
        if opened.len() == OPENED_HASHES_KEPT {
            opened.pop_front();
        }
        opened.push_back(min_identity::full_hash(plain));
        // A-S1-persist S3: the ratchet advanced — persist BEFORE returning the plaintext
        // to the caller (callers write to the inbox/UI; if a crash happens after decrypt+UI
        // but before persist, a restart re-runs the ratchet with the old epoch → fail).
        self.persist_after_op(&peer_dest, store, OnLocked::Defer)?;
        Ok(vec![RatchetAction::DecryptedApp {
            dest_hash: peer_dest,
            plaintext: pt,
        }])
    }

    /// `SendLxmfSecure` entry: MLS encrypt `plaintext`, returns the action
    /// for the caller to broadcast. `Err` if there is no Established session.
    pub fn encrypt_app(
        &mut self,
        peer_dest: &[u8; ADDRESS_LEN],
        plaintext: &[u8],
        store: &mut min_store::Store,
    ) -> Result<RatchetAction, RatchetSessionError> {
        let entry = self.entries.get_mut(peer_dest).ok_or_else(|| {
            RatchetSessionError::Registry(format!(
                "encrypt_app: no entry for {}",
                hex::encode(peer_dest)
            ))
        })?;
        let Entry::Established {
            session, link_id, ..
        } = entry
        else {
            return Err(RatchetSessionError::Registry(
                "encrypt_app: session is not Established".into(),
            ));
        };
        let ct = session.encrypt(plaintext)?;
        let link_id_copy = *link_id;
        // A-S1-persist S3: save-before-send. If the store refuses (rollback
        // detected or locked), the ciphertext will not go onto the wire — caller fail-
        // close; a retransmit covers it (LXMF stamps / Resource retry).
        self.persist_after_op(peer_dest, store, OnLocked::Fail)?;
        Ok(RatchetAction::SendOnLink {
            link_id: link_id_copy,
            wrapper_flags: F_MLS_APP_MESSAGE,
            plain: ct,
        })
    }

    /// A-S1-persist S4: restores an Established session from a previously
    /// persisted snapshot. The caller passes a NEW `link_id` (the old Link
    /// is dead after the restart). On success `Entry::Established` is ready for
    /// encrypt/decrypt, continuing the ratchet state.
    ///
    /// **P0-A invariant (WIRE-CRYPTO-2 S4, defence-in-depth):** the transport
    /// link key is not subject to restoration — the MLS ratchet (`snapshot_blob`)
    /// is restored, the Link key is not. `SESSION-STRUCTS-HOLD-UNREAD-KEY-
    /// MATERIAL`: the registry no longer receives this key — its only holder is
    /// the `LinkRegistry` (`link_state::LinkSession::derived_key`,
    /// `Zeroizing`), and it is also derived by a fresh ECDH on each Link. That is,
    /// "reattaching the old link_key" is impossible here not by agreement, but
    /// because the registry would have nothing to reattach.
    ///
    /// `persisted_version` — the version read from the store (the caller passes
    /// `row.version`). Subsequent persists increment from it.
    pub fn restore_established(
        &mut self,
        peer_dest: [u8; ADDRESS_LEN],
        snapshot_blob: &[u8],
        link_id: [u8; 16],
        persisted_version: u64,
    ) -> Result<(), RatchetSessionError> {
        let session = Session::from_snapshot(snapshot_blob).map_err(RatchetSessionError::from)?;
        let peer_credential = session
            .other_member_credential()
            .map_err(RatchetSessionError::from)?;
        self.entries.insert(
            peer_dest,
            Entry::Established {
                session,
                link_id,
                peer_credential,
                persisted_version: Some(persisted_version),
                unsaved: false,
                rekey: None,
                welcome_retx: None,
                decrypt_failures: 0,
                opened: VecDeque::new(),
            },
        );
        self.link_to_dest.insert(link_id, peer_dest);
        Ok(())
    }

    /// GC: returns the `Vec<dest_hash>` of Pending sessions whose `started_at`
    /// is older than [`RATCHET_PENDING_TTL`]. The caller emits `SecureSessionFailed`
    /// for each one.
    /// SIM-FIND-6: backoff retransmit of unfinished handshake stages
    /// (BUNDLE post-LP / RESPONSE before WELCOME / WELCOME before the first app msg).
    /// The caller (node_loop, ~500ms tick) wraps the SendOnLink actions into
    /// link-wrap and sends them. Duplicates on receive are safe: BUNDLE is idempotent
    /// (SIM-FIND-4), stray RESPONSE/WELCOME → put-back.
    pub fn tick_retransmits(&mut self, now: Instant) -> Vec<RatchetAction> {
        let mut acts = Vec::new();
        for entry in self.entries.values_mut() {
            match entry {
                Entry::PendingInitiator {
                    link_id: Some(lid),
                    bundle_plain: Some(bp),
                    last_hs_sent,
                    hs_attempts,
                    ..
                } if hs_retransmit_due(now, *last_hs_sent, *hs_attempts) => {
                    acts.push(RatchetAction::SendOnLink {
                        link_id: *lid,
                        wrapper_flags: F_MLS_HANDSHAKE,
                        plain: bp.clone(),
                    });
                    *hs_attempts += 1;
                    *last_hs_sent = now;
                }
                Entry::PendingResponder {
                    link_id,
                    response_plain,
                    last_hs_sent,
                    hs_attempts,
                    ..
                } if hs_retransmit_due(now, *last_hs_sent, *hs_attempts) => {
                    acts.push(RatchetAction::SendOnLink {
                        link_id: *link_id,
                        wrapper_flags: F_MLS_HANDSHAKE,
                        plain: response_plain.clone(),
                    });
                    *hs_attempts += 1;
                    *last_hs_sent = now;
                }
                Entry::Established {
                    welcome_retx: retx @ Some(_),
                    ..
                } => {
                    let w = retx.as_mut().expect("guard @ Some");
                    if hs_retransmit_due(now, w.last_sent, w.attempts) {
                        acts.push(RatchetAction::SendOnLink {
                            link_id: w.link_id,
                            wrapper_flags: F_MLS_HANDSHAKE,
                            plain: w.plain.clone(),
                        });
                        w.attempts += 1;
                        w.last_sent = now;
                    }
                    // Attempts exhausted — we stop holding the plain (the peer
                    // recovers via the re-bundle/rotate path on its next
                    // send).
                    if w.attempts >= HS_RETRANSMIT_MAX_ATTEMPTS
                        && now.saturating_duration_since(w.last_sent)
                            >= HS_RETRANSMIT_BASE * (1u32 << (HS_RETRANSMIT_MAX_ATTEMPTS - 1))
                    {
                        *retx = None;
                    }
                }
                _ => {}
            }
        }
        acts
    }

    /// Drop the handshakes that are dead at `now` — past
    /// [`RATCHET_PENDING_TTL`], or out of stage retransmits when fail-fast is on
    /// — and clear expired rekey slots silently. Returns each dropped peer with
    /// why it was dropped.
    pub fn gc_expired(&mut self, now: Instant) -> Vec<([u8; ADDRESS_LEN], ExpiredBy)> {
        // Rekey slots (rotate with a live Established): expired → SILENT clear,
        // WITHOUT a Failed event and WITHOUT going into the returned Vec — the session
        // keeps working, an error for the UI would be false. The peer re-initiates on its own.
        let mut stale_rekey_links: Vec<([u8; ADDRESS_LEN], [u8; LINK_ID_LEN])> = Vec::new();
        for (dest, entry) in self.entries.iter_mut() {
            if let Entry::Established {
                rekey,
                link_id: est_lid,
                ..
            } = entry
            {
                let expired_slot = rekey
                    .as_ref()
                    .is_some_and(|r| now.duration_since(r.started_at) > RATCHET_PENDING_TTL);
                if expired_slot {
                    let old = rekey.take().expect("checked is_some_and");
                    if old.link_id != *est_lid {
                        stale_rekey_links.push((*dest, old.link_id));
                    }
                }
            }
        }
        for (dest, lid) in stale_rekey_links {
            if self.link_to_dest.get(&lid) == Some(&dest) {
                self.link_to_dest.remove(&lid);
            }
        }
        // `COLD-START-STALL-UNDER-LOSS`: a stage that has exhausted its retransmits is dead
        // WELL BEFORE the TTL. Window arithmetic: the last retransmit goes out at ~the 7th
        // second (1+2+4), the stage is declared dead a further 4 s window later, that is
        // at ~the 11th, while the entry lived until 30 s — and during all these ~19 s every new
        // send got `AlreadyInFlight` and silently stayed in the queue. This was the
        // "cold start into silence": not a refusal, but a window without a single attempt.
        // The rule mirrors the existing one for `welcome_retx` (see above).
        let fail_fast = self.handshake_fail_fast;
        let grace = self.hs_stage_grace;
        let mut exhausted_now = 0u64;
        let expired: Vec<([u8; ADDRESS_LEN], ExpiredBy)> = self
            .entries
            .iter()
            .filter_map(|(dest, entry)| {
                let (started_at, stage_dead) = match entry {
                    // A pre-LP initiator has no stage: its window is `lp_wait`
                    // in node_loop, not the stage's retransmits.
                    Entry::PendingInitiator {
                        started_at,
                        bundle_plain: Some(_),
                        last_hs_sent,
                        hs_attempts,
                        ..
                    } => (
                        *started_at,
                        hs_stage_exhausted(now, *last_hs_sent, *hs_attempts, grace),
                    ),
                    Entry::PendingInitiator { started_at, .. } => (*started_at, false),
                    Entry::PendingResponder {
                        started_at,
                        last_hs_sent,
                        hs_attempts,
                        ..
                    } => (
                        *started_at,
                        hs_stage_exhausted(now, *last_hs_sent, *hs_attempts, grace),
                    ),
                    _ => return None,
                };
                let by_ttl = now.duration_since(started_at) > RATCHET_PENDING_TTL;
                let by_stage = fail_fast && stage_dead;
                if by_stage && !by_ttl {
                    exhausted_now += 1;
                    return Some((*dest, ExpiredBy::StageExhausted));
                }
                by_ttl.then_some((*dest, ExpiredBy::Ttl))
            })
            .collect();
        self.hs_exhausted += exhausted_now;
        for (dest, _) in &expired {
            if let Some(e) = self.entries.remove(dest) {
                match e {
                    Entry::PendingInitiator {
                        link_id: Some(lid), ..
                    } => {
                        self.link_to_dest.remove(&lid);
                    }
                    Entry::PendingResponder { link_id: lid, .. } => {
                        self.link_to_dest.remove(&lid);
                    }
                    _ => {}
                }
            }
        }
        expired
    }

    /// A-S4c2-link-reuse (lifetime sync): the Link died (a local STALE teardown
    /// or an incoming LINKCLOSE) — synchronize the bound session.
    ///
    /// - `Pending*` on this Link → the entry is removed; the caller emits
    ///   `SecureSessionFailed` (mirror of the `gc_expired` contract): the handshake over
    ///   a dead Link will not complete; an honest fail instead of waiting for the TTL.
    /// - `Established` on this Link → the in-memory entry is dismantled.
    ///   The persisted snapshot (A-S1 per-op CAS save) stays in the store ⇒
    ///   the next send sees `!is_established` and re-establishes via the
    ///   restore-LR fast path (resume without BUNDLE, epoch kept). Without this
    ///   the session stays bound to a dead `link_id` forever: every secure send
    ///   fails with "link session not active", and `encrypt_app` advances the ratchet
    ///   on an unsent message.
    /// - Entry bound to a DIFFERENT (newer) Link → only the stale `link_to_dest` mapping
    ///   is cleaned up, the entry is not touched → `None`.
    ///
    /// Idempotent: a repeat call for the same link_id → `None`.
    pub fn on_link_closed(&mut self, link_id: &[u8; 16]) -> Option<LinkClosedOutcome> {
        // `RELAY-DOES-NOT-CHECK-MTU` (R): the marker may exist for
        // a link_id WITHOUT a `link_to_dest` record (the Link died before
        // the Resource-delivered BUNDLE_REQUEST arrived at all) — we clear it
        // unconditionally, before the early return below.
        self.expected_bundle_via_resource.remove(link_id);
        let dest = self.link_to_dest.remove(link_id)?;
        // The rekey Link died while an Established session lives on ANOTHER Link → a silent
        // clear of the slot (the session keeps working; the peer re-initiates the rotate itself).
        if let Some(Entry::Established {
            link_id: est_lid,
            rekey,
            ..
        }) = self.entries.get_mut(&dest)
        {
            if est_lid != link_id {
                if rekey.as_ref().is_some_and(|r| r.link_id == *link_id) {
                    *rekey = None;
                }
                return None;
            }
        }
        let bound = match self.entries.get(&dest) {
            Some(Entry::PendingInitiator {
                link_id: Some(lid), ..
            }) if lid == link_id => Some(false),
            Some(Entry::PendingResponder { link_id: lid, .. }) if lid == link_id => Some(false),
            Some(Entry::Established { link_id: lid, .. }) if lid == link_id => Some(true),
            _ => None,
        };
        let was_established = bound?;
        let removed = self.entries.remove(&dest);
        // An unfinished rekey goes away together with the entry (the peer re-initiates,
        // its TTL on its side); we clean up the mapping of its link.
        if let Some(Entry::Established {
            rekey: Some(rk), ..
        }) = &removed
        {
            if rk.link_id != *link_id && self.link_to_dest.get(&rk.link_id) == Some(&dest) {
                self.link_to_dest.remove(&rk.link_id);
            }
        }
        Some(if was_established {
            LinkClosedOutcome::EstablishedDetached { dest_hash: dest }
        } else {
            LinkClosedOutcome::PendingAborted { dest_hash: dest }
        })
    }
}

/// Outcome of [`RatchetRegistry::on_link_closed`] for node_loop.
#[derive(Debug, PartialEq, Eq)]
pub enum LinkClosedOutcome {
    /// The handshake was riding a dead Link — the caller emits `SecureSessionFailed`.
    PendingAborted {
        /// The peer the handshake was with.
        dest_hash: [u8; ADDRESS_LEN],
    },
    /// The Established session is unbound from the dead Link; the state is persisted ⇒
    /// resumable (restore-LR on the next establish). The caller logs, WITHOUT
    /// `SecureSessionFailed` (the session is not lost; a UI error would be false).
    EstablishedDetached {
        /// The peer of the session.
        dest_hash: [u8; ADDRESS_LEN],
    },
}

/// Identity-binding check after Established: peer_credential ==
/// `path_table[peer_dest].ed25519`. Returns `Ok(peer_credential)` or
/// `Err(reason)` for `RatchetAction::Failed`.
fn check_identity_binding(
    session: &Session,
    peer_dest: &[u8; ADDRESS_LEN],
    peer_pub_lookup: &impl Fn(&[u8; ADDRESS_LEN]) -> Option<[u8; 32]>,
) -> Result<Vec<u8>, String> {
    let peer_cred = session
        .other_member_credential()
        .map_err(|e| e.to_string())?;
    let expected = match peer_pub_lookup(peer_dest) {
        Some(p) => p,
        None => {
            return Err(format!(
                "identity-binding: no path_table entry for {} (peer did not announce identity)",
                hex::encode(peer_dest)
            ))
        }
    };
    if peer_cred != expected.as_slice() {
        return Err("identity-binding mismatch (MITM-reject)".into());
    }
    Ok(peer_cred)
}

#[cfg(test)]
mod tests {
    use super::*;
    use min_identity::{Destination, PrivateIdentity};

    fn make(name: &str) -> (PrivateIdentity, [u8; ADDRESS_LEN], [u8; 32]) {
        let pid = PrivateIdentity::generate();
        let dest = Destination::single_input(&pid.public(), name, &["delivery"])
            .expect("dest")
            .hash;
        let pub32 = pid.public().sign_pub_bytes();
        (pid, dest, pub32)
    }

    /// TASK-264 p. 5: the first bytes that `recv_resource` tells an assembled
    /// Resource apart by are pairwise distinct. `INTRO_CARD_MAGIC` shares
    /// `0xC5` but is not here: the card is a container for a medium, not a
    /// Resource.
    #[test]
    fn resource_demux_prefixes_are_distinct() {
        let prefixes = [
            (
                "PROPAGATION_ENVELOPE_PREFIX",
                min_crypto::propagation::PROPAGATION_ENVELOPE_PREFIX,
            ),
            ("SECURE_RESOURCE_PREFIX", SECURE_RESOURCE_PREFIX),
            ("HANDSHAKE_RESOURCE_PREFIX", HANDSHAKE_RESOURCE_PREFIX),
        ];
        for (i, (a, x)) in prefixes.iter().enumerate() {
            for (b, y) in &prefixes[i + 1..] {
                assert_ne!(x, y, "{a} and {b} share the byte {x:#04x}");
            }
        }
    }

    /// `PKT-F12-mtu-policy`: the wrapper survives a round-trip and is not confused with
    /// its neighbours in the byte namespace.
    #[test]
    fn secure_resource_wrapper_roundtrips_and_rejects_neighbours() {
        let ct = vec![0x5Au8; 700];
        let wrapped = wrap_secure_resource(&ct);
        assert_eq!(wrapped.len(), ct.len() + 2);
        assert_eq!(unwrap_secure_resource(&wrapped), Some(&ct[..]));

        // Neighbours in the namespace and degenerate cases.
        assert_eq!(unwrap_secure_resource(&[]), None);
        assert_eq!(unwrap_secure_resource(&[SECURE_RESOURCE_PREFIX]), None);
        // Empty body: an MLS ciphertext is never empty.
        assert_eq!(
            unwrap_secure_resource(&[SECURE_RESOURCE_PREFIX, SECURE_RESOURCE_VER]),
            None
        );
        // A foreign version — not "half-parse it" but fail to recognise it.
        assert_eq!(
            unwrap_secure_resource(&[SECURE_RESOURCE_PREFIX, SECURE_RESOURCE_VER + 1, 0xAA]),
            None
        );
        // 0xC0 — offline envelope, 0xC3/0xC4 — parts of a PQ bundle.
        for foreign in [0xC0u8, 0xC3, 0xC4] {
            assert_eq!(
                unwrap_secure_resource(&[foreign, SECURE_RESOURCE_VER, 0xAA]),
                None,
                "prefix {foreign:#04X} belongs to another payload"
            );
        }
    }

    /// Pins the BOUNDARY of the wrapper, not its strength:
    /// the tag alone is too weak; the context discriminates.
    ///
    /// A signed LXMF starts with a random byte of `destination_hash`,
    /// so once in 65536 messages its first two bytes match ours
    /// `0xC5 0x01` — and `unwrap_secure_resource` honestly says `Some`. This is not
    /// a wrapper bug, but the reason demux on receive MUST first
    /// look at the context (an established MLS session on this Link), and only
    /// then the shape. It was exactly on sniffing by the first byte that we got burned
    /// `BUG-ENVELOPE-PREFIX-COLLISION` (1/256).
    #[test]
    fn tag_alone_is_not_a_discriminator_context_is() {
        let alice = PrivateIdentity::generate();
        let bob_dest =
            Destination::single_input(&PrivateIdentity::generate().public(), "lxmf", &["delivery"])
                .expect("dest")
                .hash;
        let mut lxmf = min_lxmf::build(&alice, bob_dest, 1.0, b"an ordinary message");
        // The very case of "lucky with the bytes": we replace exactly the first two.
        lxmf[0] = SECURE_RESOURCE_PREFIX;
        lxmf[1] = SECURE_RESOURCE_VER;
        assert!(
            unwrap_secure_resource(&lxmf).is_some(),
            "a tag alone does not tell plain LXMF from MLS payload — demux relies on the Link \
                context"
        );
    }

    /// `RELAY-DOES-NOT-CHECK-MTU` (R): the same shape as
    /// `secure_resource_wrapper_roundtrips_and_rejects_neighbours`, for the
    /// handshake wrapper (`0xC6`, not `0xC5`).
    #[test]
    fn handshake_resource_wrapper_roundtrips_and_rejects_neighbours() {
        let plain = vec![HS_TYPE_BUNDLE_REQUEST; 1626];
        let wrapped = wrap_handshake_resource(&plain);
        assert_eq!(wrapped.len(), plain.len() + 2);
        assert_eq!(unwrap_handshake_resource(&wrapped), Some(&plain[..]));

        assert_eq!(unwrap_handshake_resource(&[]), None);
        assert_eq!(
            unwrap_handshake_resource(&[HANDSHAKE_RESOURCE_PREFIX]),
            None
        );
        assert_eq!(
            unwrap_handshake_resource(&[HANDSHAKE_RESOURCE_PREFIX, HANDSHAKE_RESOURCE_VER]),
            None
        );
        assert_eq!(
            unwrap_handshake_resource(&[
                HANDSHAKE_RESOURCE_PREFIX,
                HANDSHAKE_RESOURCE_VER + 1,
                0xAA
            ]),
            None
        );
        // Neighbours in the namespace, including `0xC5` (app body).
        for foreign in [0xC0u8, 0xC3, 0xC4, SECURE_RESOURCE_PREFIX] {
            assert_eq!(
                unwrap_handshake_resource(&[foreign, HANDSHAKE_RESOURCE_VER, 0xAA]),
                None,
                "prefix {foreign:#04X} belongs to another payload"
            );
        }
    }

    /// Only BUNDLE_REQUEST asks for the raw marker before the ADV — RESPONSE_AND_KP and
    /// WELCOME answer something that already knows `dest_for_link`.
    #[test]
    fn handshake_stage_needs_announce_only_for_bundle_request() {
        assert!(handshake_stage_needs_announce(&[
            HS_TYPE_BUNDLE_REQUEST,
            0xAA
        ]));
        assert!(!handshake_stage_needs_announce(&[
            HS_TYPE_RESPONSE_AND_KP,
            0xAA
        ]));
        assert!(!handshake_stage_needs_announce(&[HS_TYPE_WELCOME, 0xAA]));
        assert!(!handshake_stage_needs_announce(&[]));
    }

    /// `RELAY-DOES-NOT-CHECK-MTU` (R): the demux gate before and after the marker, and
    /// removal of the marker when the Link is closed, even when `dest_for_link` for
    /// it never appeared (BUNDLE_REQUEST did not arrive at all).
    #[test]
    fn accepts_resource_handshake_gates_on_marker_or_dest() {
        let (_bob_pid, bob_dest, _bob_pub) = make("lxmf");
        let mut bob = RatchetRegistry::new(bob_dest);
        let link_id = [0x33u8; 16];
        let link_key = [0x44u8; 64];

        assert!(!bob.accepts_resource_handshake(&link_id));

        let marker = wrap_for_ratchet(
            &[],
            &link_id,
            min_crypto::LINK_DIR_INITIATOR,
            F_MLS_HANDSHAKE_RESOURCE_ANNOUNCE,
            &link_key,
        );
        let mut store_b = min_store::Store::open_in_memory().expect("store-b");
        let acts = bob
            .on_link_message(
                link_id,
                link_key,
                min_crypto::LINK_DIR_INITIATOR,
                &marker,
                None,
                &_bob_pid,
                |_| None,
                &mut store_b,
            )
            .expect("marker: an empty plain is not rejected");
        assert!(acts.is_empty(), "the marker produces no actions");
        assert!(bob.accepts_resource_handshake(&link_id));

        // the Link died before the Resource-BUNDLE_REQUEST arrived: the marker
        // is removed, although `link_to_dest` for this link_id never
        // existed (the early return of `on_link_closed` does not see it).
        assert!(bob.on_link_closed(&link_id).is_none());
        assert!(!bob.accepts_resource_handshake(&link_id));
    }

    /// `RELAY-DOES-NOT-CHECK-MTU` (R): a full handshake, but all three stages —
    /// as Resources (`wrap_handshake_resource`/`on_resource_handshake_message`),
    /// not as one raw frame. BUNDLE_REQUEST is preceded by a raw marker, as
    /// `accepts_resource_handshake` on Bob's side requires.
    #[test]
    fn full_handshake_via_resource_round_trip() {
        let (alice_pid, alice_dest, alice_pub) = make("lxmf");
        let (bob_pid, bob_dest, bob_pub) = make("lxmf");
        let link_id = [0xEFu8; 16];
        let link_key = [0x99u8; 64];

        let mut alice = RatchetRegistry::new(alice_dest);
        let mut bob = RatchetRegistry::new(bob_dest);
        let mut store_a = min_store::Store::open_in_memory().expect("store-a");
        let mut store_b = min_store::Store::open_in_memory().expect("store-b");

        let alice_lookup = |dh: &[u8; ADDRESS_LEN]| -> Option<[u8; 32]> {
            (*dh == alice_dest).then_some(alice_pub)
        };
        let bob_lookup =
            |dh: &[u8; ADDRESS_LEN]| -> Option<[u8; 32]> { (*dh == bob_dest).then_some(bob_pub) };

        // Alice: start + on_link_established → BUNDLE_REQUEST.
        alice.start_initiator(bob_dest, &alice_pid).expect("start");
        let acts = alice
            .on_link_established_as_initiator(bob_dest, link_id)
            .expect("on_link_established");
        let RatchetAction::SendOnLink {
            plain: bundle_req, ..
        } = &acts[0]
        else {
            panic!("expected SendOnLink")
        };
        assert!(handshake_stage_needs_announce(bundle_req));

        // The marker before the ADV: without it Bob would not recognise the Resource cargo as his.
        let marker = wrap_for_ratchet(
            &[],
            &link_id,
            min_crypto::LINK_DIR_INITIATOR,
            F_MLS_HANDSHAKE_RESOURCE_ANNOUNCE,
            &link_key,
        );
        bob.on_link_message(
            link_id,
            link_key,
            min_crypto::LINK_DIR_INITIATOR,
            &marker,
            Some(alice_dest),
            &bob_pid,
            alice_lookup,
            &mut store_b,
        )
        .expect("marker");
        assert!(bob.accepts_resource_handshake(&link_id));

        let bob_acts = bob
            .on_resource_handshake_message(
                link_id,
                bundle_req,
                Some(alice_dest),
                &bob_pid,
                alice_lookup,
                &mut store_b,
            )
            .expect("bob resource BUNDLE_REQUEST");
        // The marker is one-shot: removed inside on_resource_handshake_message.
        assert_eq!(bob.dest_for_link(&link_id), Some(alice_dest));
        let RatchetAction::SendOnLink {
            plain: response_kp, ..
        } = &bob_acts[0]
        else {
            panic!("expected SendOnLink (RESPONSE_AND_KP)")
        };
        assert!(!handshake_stage_needs_announce(response_kp));

        // RESPONSE_AND_KP: Alice already knows dest_for_link (she set up the link_id
        // in on_link_established_as_initiator) — no marker needed.
        assert!(alice.accepts_resource_handshake(&link_id));
        let alice_acts = alice
            .on_resource_handshake_message(
                link_id,
                response_kp,
                Some(bob_dest),
                &alice_pid,
                bob_lookup,
                &mut store_a,
            )
            .expect("alice resource RESPONSE_AND_KP");
        assert!(matches!(alice_acts[0], RatchetAction::SendOnLink { .. }));
        assert!(matches!(
            alice_acts[1],
            RatchetAction::Established {
                role: LinkRole::Initiator,
                ..
            }
        ));
        let RatchetAction::SendOnLink {
            plain: welcome_plain,
            ..
        } = &alice_acts[0]
        else {
            unreachable!()
        };
        assert!(!handshake_stage_needs_announce(welcome_plain));

        // WELCOME: Bob already knows dest_for_link (set up at BUNDLE_REQUEST).
        let bob_acts2 = bob
            .on_resource_handshake_message(
                link_id,
                welcome_plain,
                Some(alice_dest),
                &bob_pid,
                alice_lookup,
                &mut store_b,
            )
            .expect("bob resource WELCOME");
        assert!(matches!(
            bob_acts2[0],
            RatchetAction::Established {
                role: LinkRole::Responder,
                ..
            }
        ));

        assert!(alice.is_established(&bob_dest));
        assert!(bob.is_established(&alice_dest));
    }

    /// ANNOUNCE-A4 (answering side): removing `PendingResponder` does not break
    /// a retry — the second BUNDLE_REQUEST is served as fresh.
    ///
    /// This is the load-bearing property of the gate: the node does not answer an unverified
    /// identity, but
    /// does not refuse it forever — it just waits for a retry (SIM-FIND-6),
    /// which by then finds the bundle already fetched.
    #[test]
    fn dropped_pending_responder_lets_the_repeat_start_over() {
        let (alice_pid, alice_dest, alice_pub) = make("lxmf");
        let (bob_pid, bob_dest, _bob_pub) = make("lxmf");
        let link_id = [0x11u8; 16];
        let link_key = [0x22u8; 64];

        let mut alice = RatchetRegistry::new(alice_dest);
        let mut bob = RatchetRegistry::new(bob_dest);
        let mut store_b = min_store::Store::open_in_memory().expect("store-b");

        alice.start_initiator(bob_dest, &alice_pid).expect("start");
        let acts = alice
            .on_link_established_as_initiator(bob_dest, link_id)
            .expect("on_link_established");
        let RatchetAction::SendOnLink {
            wrapper_flags,
            plain: bundle_req,
            ..
        } = &acts[0]
        else {
            panic!("expected SendOnLink")
        };
        let wire = wrap_for_ratchet(
            bundle_req,
            &link_id,
            min_crypto::LINK_DIR_INITIATOR,
            *wrapper_flags,
            &link_key,
        );
        let lookup = |dh: &[u8; ADDRESS_LEN]| -> Option<[u8; 32]> {
            (*dh == alice_dest).then_some(alice_pub)
        };

        bob.on_link_message(
            link_id,
            link_key,
            min_crypto::LINK_DIR_INITIATOR,
            &wire,
            Some(alice_dest),
            &bob_pid,
            lookup,
            &mut store_b,
        )
        .expect("the first BUNDLE_REQUEST");
        // The initiator's address is now known — the bundle-fetch trigger sits right here.
        assert_eq!(bob.dest_for_link(&link_id), Some(alice_dest));
        assert!(bob.drop_pending_responder(&alice_dest));
        assert_eq!(
            bob.dest_for_link(&link_id),
            None,
            "link mapping removed too"
        );
        assert!(
            !bob.drop_pending_responder(&alice_dest),
            "idempotent: nothing left to remove"
        );

        // A repeat of the same request (the initiator's retransmit) is served again.
        let again = bob
            .on_link_message(
                link_id,
                link_key,
                min_crypto::LINK_DIR_INITIATOR,
                &wire,
                Some(alice_dest),
                &bob_pid,
                lookup,
                &mut store_b,
            )
            .expect("BUNDLE_REQUEST repeat after pending removal");
        assert!(matches!(again[0], RatchetAction::SendOnLink { .. }));
        assert_eq!(bob.dest_for_link(&link_id), Some(alice_dest));
    }

    /// …and the gate does not touch a live session: a missing bundle is no reason to tear down what
    /// is already established and verified.
    #[test]
    fn drop_pending_responder_leaves_established_alone() {
        let (_alice_pid, alice_dest, _alice_pub) = make("lxmf");
        let (_bob_pid, bob_dest, _bob_pub) = make("lxmf");
        let mut bob = RatchetRegistry::new(bob_dest);
        assert!(
            !bob.drop_pending_responder(&alice_dest),
            "empty registry — no-op"
        );
    }

    /// A full handshake in one test without transport: we check that
    /// the registry brings both sides to Established and encrypt/decrypt
    /// an app round-trip works.
    #[test]
    fn full_handshake_via_registry_and_app_round_trip() {
        let (alice_pid, alice_dest, alice_pub) = make("lxmf");
        let (bob_pid, bob_dest, bob_pub) = make("lxmf");
        let link_id = [0xABu8; 16];
        let link_key = [0xCDu8; 64];

        let mut alice = RatchetRegistry::new(alice_dest);
        let mut bob = RatchetRegistry::new(bob_dest);
        let mut store_a = min_store::Store::open_in_memory().expect("store-a");
        let mut store_b = min_store::Store::open_in_memory().expect("store-b");

        // Alice: start + on_link_established.
        alice.start_initiator(bob_dest, &alice_pid).expect("start");
        let acts = alice
            .on_link_established_as_initiator(bob_dest, link_id)
            .expect("on_link_established");
        let RatchetAction::SendOnLink {
            wrapper_flags,
            plain: bundle_req,
            ..
        } = &acts[0]
        else {
            panic!("expected SendOnLink")
        };
        assert_eq!(*wrapper_flags, F_MLS_HANDSHAKE);

        // wrap for the wire check (used by the integ-test caller).
        let wire_bundle = wrap_for_ratchet(
            bundle_req,
            &link_id,
            min_crypto::LINK_DIR_INITIATOR,
            *wrapper_flags,
            &link_key,
        );

        // Bob (peer_pub_lookup returns alice_pub under alice_dest):
        let alice_lookup = |dh: &[u8; ADDRESS_LEN]| -> Option<[u8; 32]> {
            if *dh == alice_dest {
                Some(alice_pub)
            } else {
                None
            }
        };
        let bob_acts = bob
            .on_link_message(
                link_id,
                link_key,
                min_crypto::LINK_DIR_INITIATOR,
                &wire_bundle,
                Some(alice_dest),
                &bob_pid,
                alice_lookup,
                &mut store_b,
            )
            .expect("bob on_link_message");
        let RatchetAction::SendOnLink {
            plain: response_kp, ..
        } = &bob_acts[0]
        else {
            panic!("expected SendOnLink (RESPONSE_AND_KP)")
        };
        let wire_response = wrap_for_ratchet(
            response_kp,
            &link_id,
            min_crypto::LINK_DIR_RESPONDER,
            F_MLS_HANDSHAKE,
            &link_key,
        );

        // Alice:
        let bob_lookup = |dh: &[u8; ADDRESS_LEN]| -> Option<[u8; 32]> {
            if *dh == bob_dest {
                Some(bob_pub)
            } else {
                None
            }
        };
        let alice_acts = alice
            .on_link_message(
                link_id,
                link_key,
                min_crypto::LINK_DIR_RESPONDER,
                &wire_response,
                Some(bob_dest),
                &alice_pid,
                bob_lookup,
                &mut store_a,
            )
            .expect("alice on_link_message");
        // There must be 2 actions: SendOnLink(WELCOME) + Established.
        assert!(matches!(alice_acts[0], RatchetAction::SendOnLink { .. }));
        assert!(matches!(
            alice_acts[1],
            RatchetAction::Established {
                role: LinkRole::Initiator,
                ..
            }
        ));
        let RatchetAction::SendOnLink {
            plain: welcome_plain,
            ..
        } = &alice_acts[0]
        else {
            unreachable!()
        };
        let wire_welcome = wrap_for_ratchet(
            welcome_plain,
            &link_id,
            min_crypto::LINK_DIR_INITIATOR,
            F_MLS_HANDSHAKE,
            &link_key,
        );

        // Bob:
        let bob_acts2 = bob
            .on_link_message(
                link_id,
                link_key,
                min_crypto::LINK_DIR_INITIATOR,
                &wire_welcome,
                Some(alice_dest),
                &bob_pid,
                alice_lookup,
                &mut store_b,
            )
            .expect("bob on_welcome");
        assert!(matches!(
            bob_acts2[0],
            RatchetAction::Established {
                role: LinkRole::Responder,
                ..
            }
        ));

        // Both sides Established.
        assert!(alice.is_established(&bob_dest));
        assert!(bob.is_established(&alice_dest));

        // App round-trip.
        let RatchetAction::SendOnLink {
            plain: app_ct,
            wrapper_flags: app_flags,
            ..
        } = alice
            .encrypt_app(&bob_dest, b"hello", &mut store_a)
            .expect("alice encrypt")
        else {
            panic!()
        };
        assert_eq!(app_flags, F_MLS_APP_MESSAGE);
        let wire_app = wrap_for_ratchet(
            &app_ct,
            &link_id,
            min_crypto::LINK_DIR_INITIATOR,
            app_flags,
            &link_key,
        );
        let bob_app = bob
            .on_link_message(
                link_id,
                link_key,
                min_crypto::LINK_DIR_INITIATOR,
                &wire_app,
                Some(alice_dest),
                &bob_pid,
                alice_lookup,
                &mut store_b,
            )
            .expect("bob app");
        let RatchetAction::DecryptedApp {
            dest_hash,
            plaintext,
        } = &bob_app[0]
        else {
            panic!()
        };
        assert_eq!(*dest_hash, alice_dest);
        assert_eq!(plaintext, b"hello");
    }

    /// SIM-FIND-4 (ratchet layer): a duplicate BUNDLE_REQUEST (flood copy:
    /// direct + relay) does NOT rebuild the HandshakeResponder. Expectation: the second
    /// call returns a byte-identical RESPONSE, and the handshake completed
    /// by the FIRST RESPONSE still converges (Established on both sides).
    #[test]
    fn duplicate_bundle_request_is_idempotent_and_handshake_completes() {
        let (alice_pid, alice_dest, alice_pub) = make("lxmf");
        let (bob_pid, bob_dest, bob_pub) = make("lxmf");
        let link_id = [0xABu8; 16];
        let link_key = [0xCDu8; 64];

        let mut alice = RatchetRegistry::new(alice_dest);
        let mut bob = RatchetRegistry::new(bob_dest);
        let mut store_a = min_store::Store::open_in_memory().expect("store-a");
        let mut store_b = min_store::Store::open_in_memory().expect("store-b");

        alice.start_initiator(bob_dest, &alice_pid).expect("start");
        let acts = alice
            .on_link_established_as_initiator(bob_dest, link_id)
            .expect("on_link_established");
        let RatchetAction::SendOnLink {
            plain: bundle_req, ..
        } = &acts[0]
        else {
            panic!("expected SendOnLink")
        };
        let wire_bundle = wrap_for_ratchet(
            bundle_req,
            &link_id,
            min_crypto::LINK_DIR_INITIATOR,
            F_MLS_HANDSHAKE,
            &link_key,
        );

        let alice_lookup = |dh: &[u8; ADDRESS_LEN]| -> Option<[u8; 32]> {
            (*dh == alice_dest).then_some(alice_pub)
        };
        let bob_lookup =
            |dh: &[u8; ADDRESS_LEN]| -> Option<[u8; 32]> { (*dh == bob_dest).then_some(bob_pub) };

        // Bob receives BUNDLE_REQUEST twice (a flood duplicate).
        let resp1 = bob
            .on_link_message(
                link_id,
                link_key,
                min_crypto::LINK_DIR_INITIATOR,
                &wire_bundle,
                Some(alice_dest),
                &bob_pid,
                alice_lookup,
                &mut store_b,
            )
            .expect("bob first bundle");
        let resp2 = bob
            .on_link_message(
                link_id,
                link_key,
                min_crypto::LINK_DIR_INITIATOR,
                &wire_bundle,
                Some(alice_dest),
                &bob_pid,
                alice_lookup,
                &mut store_b,
            )
            .expect("bob dup bundle");
        let RatchetAction::SendOnLink { plain: r1, .. } = &resp1[0] else {
            panic!("expected RESPONSE #1")
        };
        let RatchetAction::SendOnLink { plain: r2, .. } = &resp2[0] else {
            panic!("expected RESPONSE #2 (idempotent re-send)")
        };
        assert_eq!(
            r1, r2,
            "a duplicate BUNDLE_REQUEST must yield an identical RESPONSE"
        );

        // Alice completes on the FIRST RESPONSE (the real arrival order).
        let wire_response = wrap_for_ratchet(
            r1,
            &link_id,
            min_crypto::LINK_DIR_RESPONDER,
            F_MLS_HANDSHAKE,
            &link_key,
        );
        let alice_acts = alice
            .on_link_message(
                link_id,
                link_key,
                min_crypto::LINK_DIR_RESPONDER,
                &wire_response,
                Some(bob_dest),
                &alice_pid,
                bob_lookup,
                &mut store_a,
            )
            .expect("alice on RESPONSE");
        let RatchetAction::SendOnLink {
            plain: welcome_plain,
            ..
        } = &alice_acts[0]
        else {
            panic!("expected WELCOME")
        };
        let wire_welcome = wrap_for_ratchet(
            welcome_plain,
            &link_id,
            min_crypto::LINK_DIR_INITIATOR,
            F_MLS_HANDSHAKE,
            &link_key,
        );
        let bob_acts = bob
            .on_link_message(
                link_id,
                link_key,
                min_crypto::LINK_DIR_INITIATOR,
                &wire_welcome,
                Some(alice_dest),
                &bob_pid,
                alice_lookup,
                &mut store_b,
            )
            .expect("bob on WELCOME — before the fix there was state divergence here");
        assert!(matches!(
            bob_acts[0],
            RatchetAction::Established {
                role: LinkRole::Responder,
                ..
            }
        ));
        assert!(alice.is_established(&bob_dest));
        assert!(bob.is_established(&alice_dest));
    }

    /// SIM-FIND-6: RESPONSE lost — the responder's tick_retransmits re-sends
    /// it on backoff; alice completes on the retransmit; WELCOME lost —
    /// alice's tick_retransmits re-sends; bob completes. Both tails converge.
    #[test]
    fn tick_retransmits_recovers_lost_response_and_welcome() {
        let (alice_pid, alice_dest, alice_pub) = make("lxmf");
        let (bob_pid, bob_dest, bob_pub) = make("lxmf");
        let link_id = [0xABu8; 16];
        let link_key = [0xCDu8; 64];

        let mut alice = RatchetRegistry::new(alice_dest);
        let mut bob = RatchetRegistry::new(bob_dest);
        let mut store_a = min_store::Store::open_in_memory().unwrap();
        let mut store_b = min_store::Store::open_in_memory().unwrap();

        let alice_lookup = move |dh: &[u8; ADDRESS_LEN]| (*dh == alice_dest).then_some(alice_pub);
        let bob_lookup = move |dh: &[u8; ADDRESS_LEN]| (*dh == bob_dest).then_some(bob_pub);

        alice.start_initiator(bob_dest, &alice_pid).unwrap();
        let acts = alice
            .on_link_established_as_initiator(bob_dest, link_id)
            .unwrap();
        let RatchetAction::SendOnLink {
            plain: bundle_req, ..
        } = &acts[0]
        else {
            unreachable!()
        };
        let wire_bundle = wrap_for_ratchet(
            bundle_req,
            &link_id,
            min_crypto::LINK_DIR_INITIATOR,
            F_MLS_HANDSHAKE,
            &link_key,
        );
        // Bob processed the BUNDLE; his RESPONSE is "lost" (we do not deliver it).
        let _lost = bob
            .on_link_message(
                link_id,
                link_key,
                min_crypto::LINK_DIR_INITIATOR,
                &wire_bundle,
                Some(alice_dest),
                &bob_pid,
                alice_lookup,
                &mut store_b,
            )
            .unwrap();

        // Before the backoff deadline the tick stays silent; after — it re-sends the RESPONSE.
        let now = Instant::now();
        assert!(bob.tick_retransmits(now).is_empty());
        let retx = bob.tick_retransmits(now + HS_RETRANSMIT_BASE);
        assert_eq!(retx.len(), 1, "RESPONSE must be relayed");
        let RatchetAction::SendOnLink {
            plain: response_kp, ..
        } = &retx[0]
        else {
            unreachable!()
        };

        // Alice completes on the retransmit; her WELCOME is "lost".
        let wire_response = wrap_for_ratchet(
            response_kp,
            &link_id,
            min_crypto::LINK_DIR_RESPONDER,
            F_MLS_HANDSHAKE,
            &link_key,
        );
        let alice_acts = alice
            .on_link_message(
                link_id,
                link_key,
                min_crypto::LINK_DIR_RESPONDER,
                &wire_response,
                Some(bob_dest),
                &alice_pid,
                bob_lookup,
                &mut store_a,
            )
            .unwrap();
        assert!(matches!(alice_acts[0], RatchetAction::SendOnLink { .. }));
        assert!(alice.is_established(&bob_dest));

        // WELCOME retransmit from alice — bob completes on it.
        let wretx = alice.tick_retransmits(now + HS_RETRANSMIT_BASE * 2);
        assert_eq!(wretx.len(), 1, "WELCOME must be relayed");
        let RatchetAction::SendOnLink {
            plain: welcome_plain,
            ..
        } = &wretx[0]
        else {
            unreachable!()
        };
        let wire_welcome = wrap_for_ratchet(
            welcome_plain,
            &link_id,
            min_crypto::LINK_DIR_INITIATOR,
            F_MLS_HANDSHAKE,
            &link_key,
        );
        let bob_acts = bob
            .on_link_message(
                link_id,
                link_key,
                min_crypto::LINK_DIR_INITIATOR,
                &wire_welcome,
                Some(alice_dest),
                &bob_pid,
                alice_lookup,
                &mut store_b,
            )
            .unwrap();
        assert!(matches!(bob_acts[0], RatchetAction::Established { .. }));
        assert!(bob.is_established(&alice_dest));
    }

    /// SIM-FIND-6: a duplicate RESPONSE at an Established initiator with an
    /// unconfirmed WELCOME → an immediate WELCOME re-send (not a stray Err).
    #[test]
    fn dup_response_triggers_welcome_resend() {
        let (alice_pid, alice_dest, alice_pub) = make("lxmf");
        let (bob_pid, bob_dest, bob_pub) = make("lxmf");
        let link_id = [0xABu8; 16];
        let link_key = [0xCDu8; 64];

        let mut alice = RatchetRegistry::new(alice_dest);
        let mut bob = RatchetRegistry::new(bob_dest);
        let mut store_a = min_store::Store::open_in_memory().unwrap();
        let mut store_b = min_store::Store::open_in_memory().unwrap();

        let alice_lookup = move |dh: &[u8; ADDRESS_LEN]| (*dh == alice_dest).then_some(alice_pub);
        let bob_lookup = move |dh: &[u8; ADDRESS_LEN]| (*dh == bob_dest).then_some(bob_pub);

        alice.start_initiator(bob_dest, &alice_pid).unwrap();
        let acts = alice
            .on_link_established_as_initiator(bob_dest, link_id)
            .unwrap();
        let RatchetAction::SendOnLink {
            plain: bundle_req, ..
        } = &acts[0]
        else {
            unreachable!()
        };
        let wire_bundle = wrap_for_ratchet(
            bundle_req,
            &link_id,
            min_crypto::LINK_DIR_INITIATOR,
            F_MLS_HANDSHAKE,
            &link_key,
        );
        let bob_acts = bob
            .on_link_message(
                link_id,
                link_key,
                min_crypto::LINK_DIR_INITIATOR,
                &wire_bundle,
                Some(alice_dest),
                &bob_pid,
                alice_lookup,
                &mut store_b,
            )
            .unwrap();
        let RatchetAction::SendOnLink {
            plain: response_kp, ..
        } = &bob_acts[0]
        else {
            unreachable!()
        };
        let wire_response = wrap_for_ratchet(
            response_kp,
            &link_id,
            min_crypto::LINK_DIR_RESPONDER,
            F_MLS_HANDSHAKE,
            &link_key,
        );
        let first = alice
            .on_link_message(
                link_id,
                link_key,
                min_crypto::LINK_DIR_RESPONDER,
                &wire_response,
                Some(bob_dest),
                &alice_pid,
                bob_lookup,
                &mut store_a,
            )
            .unwrap();
        let RatchetAction::SendOnLink {
            plain: welcome1, ..
        } = &first[0]
        else {
            unreachable!()
        };
        let welcome1 = welcome1.clone();

        // Duplicate RESPONSE (bob retransmits, WELCOME did not arrive) → alice
        // re-sends a byte-identical WELCOME instead of an Err.
        let dup = alice
            .on_link_message(
                link_id,
                link_key,
                min_crypto::LINK_DIR_RESPONDER,
                &wire_response,
                Some(bob_dest),
                &alice_pid,
                bob_lookup,
                &mut store_a,
            )
            .expect("a duplicate RESPONSE must not be an error");
        let RatchetAction::SendOnLink {
            plain: welcome2, ..
        } = &dup[0]
        else {
            panic!("expected a WELCOME re-send")
        };
        assert_eq!(&welcome1, welcome2, "WELCOME re-send is byte-identical");
        assert!(alice.is_established(&bob_dest), "alice's session intact");
    }

    /// Identity-binding MITM reject: peer_pub_lookup returns a DIFFERENT Ed25519
    /// (not the one the peer declared in the MLS credential) ⇒ Failed instead of Established.
    #[test]
    fn identity_binding_mismatch_rejects() {
        let (alice_pid, alice_dest, _alice_pub_true) = make("lxmf");
        let (bob_pid, bob_dest, bob_pub) = make("lxmf");
        let link_id = [0x11u8; 16];
        let link_key = [0x22u8; 64];

        let mut alice = RatchetRegistry::new(alice_dest);
        let mut bob = RatchetRegistry::new(bob_dest);
        let mut store_a = min_store::Store::open_in_memory().expect("store-a");
        let mut store_b = min_store::Store::open_in_memory().expect("store-b");
        alice.start_initiator(bob_dest, &alice_pid).expect("start");
        let acts = alice
            .on_link_established_as_initiator(bob_dest, link_id)
            .expect("link");
        let RatchetAction::SendOnLink { plain: bundle, .. } = &acts[0] else {
            unreachable!()
        };
        let wire_bundle = wrap_for_ratchet(
            bundle,
            &link_id,
            min_crypto::LINK_DIR_INITIATOR,
            F_MLS_HANDSHAKE,
            &link_key,
        );

        // Bob's lookup for alice = CORRECT (alice_pub_true) — bob
        // hands out RESPONSE_AND_KP without an identity check on its own
        // side (identity binding is done AFTER Established).
        // Alice's lookup for bob — we mock an ATTACKING Ed25519 (≠ bob_cred);
        // alice expects bob_pub_true, sees the attacker ⇒ Failed.
        let attacker = [0xFFu8; 32];
        let _alice_pub_used = _alice_pub_true;
        let alice_lookup_true = move |dh: &[u8; ADDRESS_LEN]| -> Option<[u8; 32]> {
            if *dh == alice_dest {
                Some(_alice_pub_used)
            } else {
                None
            }
        };
        let alice_lookup_attacker =
            |_dh: &[u8; ADDRESS_LEN]| -> Option<[u8; 32]> { Some(attacker) };
        let _ = bob_pub; // bob_pub is unused in this test (mock-attacker scenario)
        let bob_acts = bob
            .on_link_message(
                link_id,
                link_key,
                min_crypto::LINK_DIR_INITIATOR,
                &wire_bundle,
                Some(alice_dest),
                &bob_pid,
                alice_lookup_true,
                &mut store_b,
            )
            .expect("bob");
        let RatchetAction::SendOnLink {
            plain: response_kp, ..
        } = &bob_acts[0]
        else {
            unreachable!()
        };
        let wire_response = wrap_for_ratchet(
            response_kp,
            &link_id,
            min_crypto::LINK_DIR_RESPONDER,
            F_MLS_HANDSHAKE,
            &link_key,
        );

        let alice_acts = alice
            .on_link_message(
                link_id,
                link_key,
                min_crypto::LINK_DIR_RESPONDER,
                &wire_response,
                Some(bob_dest),
                &alice_pid,
                alice_lookup_attacker,
                &mut store_a,
            )
            .expect("alice");
        // Must be Failed, not Established.
        assert!(
            alice_acts.iter().any(|a| matches!(
                a,
                RatchetAction::Failed { reason, .. } if reason.contains("identity-binding")
            )),
            "expected Failed(identity-binding), got {alice_acts:?}"
        );
        assert!(
            !alice_acts
                .iter()
                .any(|a| matches!(a, RatchetAction::Established { .. })),
            "Established must NOT arise on mismatch"
        );
    }

    /// Concurrent-init tiebreak: lower-dest_hash-wins. A symmetric
    /// scenario — both EstablishSecureSession at once toward each other,
    /// then each side receives the foreign BUNDLE_REQUEST.
    #[test]
    fn concurrent_init_lower_dest_hash_wins() {
        let pid_a = PrivateIdentity::generate();
        let dest_a_full = Destination::single_input(&pid_a.public(), "lxmf", &["delivery"])
            .expect("a")
            .hash;
        let pid_b = PrivateIdentity::generate();
        let dest_b_full = Destination::single_input(&pid_b.public(), "lxmf", &["delivery"])
            .expect("b")
            .hash;
        // Force dest_a < dest_b so the tiebreak is deterministic.
        let (mut dest_a, mut dest_b) = (dest_a_full, dest_b_full);
        if dest_a > dest_b {
            std::mem::swap(&mut dest_a, &mut dest_b);
        }
        let mut low = RatchetRegistry::new(dest_a);
        let mut high = RatchetRegistry::new(dest_b);
        let mut store_low = min_store::Store::open_in_memory().expect("store-low");
        let mut store_high = min_store::Store::open_in_memory().expect("store-high");
        low.start_initiator(dest_b, &pid_a).expect("low start");
        high.start_initiator(dest_a, &pid_b).expect("high start");

        // Simulate a bundle from the high side to the low side.
        let link_id = [0xAAu8; 16];
        let link_key = [0xBBu8; 64];
        let _ = high
            .on_link_established_as_initiator(dest_a, link_id)
            .expect("high link");
        // High built its own BUNDLE_REQUEST with initiator_dest_hash=dest_b.
        // Low receives — peer=high, my_dest=dest_a, dest_a < dest_b ⇒ keep mine,
        // ignore the foreign bundle. We simulate playing high's bundle to low.
        // Should we first take the bundle itself out of low.entries[dest_b].handshake? No —
        // we need OUR OWN handshake object, we have no access. We simulate
        // with a separate pair: high builds its own Initiator + start by hand, low
        // imitates the receive.
        let mut high_init_only =
            HandshakeInitiator::new(Identity::from_min_identity(&pid_b).expect("hi"), dest_b);
        let high_bundle_plain = high_init_only.start().expect("hb start");
        let wire = wrap_for_ratchet(
            &high_bundle_plain,
            &link_id,
            min_crypto::LINK_DIR_INITIATOR,
            F_MLS_HANDSHAKE,
            &link_key,
        );
        let acts = low
            .on_link_message(
                link_id,
                link_key,
                min_crypto::LINK_DIR_INITIATOR,
                &wire,
                Some(dest_b),
                &pid_a,
                |_| Some([0u8; 32]),
                &mut store_low,
            )
            .expect("low recv");
        assert!(
            acts.is_empty(),
            "low (my < peer) must ignore the foreign bundle on concurrent init, got {acts:?}"
        );

        // Symmetrically: a low bundle → high must accept it (drop its own Initiator,
        // become Responder).
        let mut low_init_only =
            HandshakeInitiator::new(Identity::from_min_identity(&pid_a).expect("lo"), dest_a);
        let low_bundle_plain = low_init_only.start().expect("lb start");
        let link_id_b = [0xCCu8; 16];
        let wire2 = wrap_for_ratchet(
            &low_bundle_plain,
            &link_id_b,
            min_crypto::LINK_DIR_INITIATOR,
            F_MLS_HANDSHAKE,
            &link_key,
        );
        let acts2 = high
            .on_link_message(
                link_id_b,
                link_key,
                min_crypto::LINK_DIR_INITIATOR,
                &wire2,
                Some(dest_a),
                &pid_b,
                |_| Some([0u8; 32]),
                &mut store_high,
            )
            .expect("high recv");
        assert!(
            acts2.iter().any(
                |a| matches!(a, RatchetAction::SendOnLink { wrapper_flags, .. }
                                  if *wrapper_flags == F_MLS_HANDSHAKE)
            ),
            "high (my > peer) must answer RESPONSE_AND_KP (transition to Responder)"
        );
    }

    /// `gc_expired` removes Pending entries older than the TTL.
    /// A-S1-persist S3: after each MLS state-mutating operation the store
    /// holds an updated (sealed) snapshot row with an incremented
    /// version. Save-before-send guarantees: the action is returned to the caller
    /// ONLY once the blob is written.
    #[test]
    fn persist_after_each_state_mutation() {
        let (alice_pid, alice_dest, alice_pub) = make("lxmf");
        let (bob_pid, bob_dest, bob_pub) = make("lxmf");
        let link_id = [0xABu8; 16];
        let link_key = [0xCDu8; 64];

        let mut alice = RatchetRegistry::new(alice_dest);
        let mut bob = RatchetRegistry::new(bob_dest);
        let mut store_a = min_store::Store::open_in_memory().expect("store-a");
        let mut store_b = min_store::Store::open_in_memory().expect("store-b");

        // Polnyy handshake.
        alice.start_initiator(bob_dest, &alice_pid).unwrap();
        let acts = alice
            .on_link_established_as_initiator(bob_dest, link_id)
            .unwrap();
        let RatchetAction::SendOnLink {
            plain: bundle_req, ..
        } = &acts[0]
        else {
            unreachable!()
        };
        let wire_bundle = wrap_for_ratchet(
            bundle_req,
            &link_id,
            min_crypto::LINK_DIR_INITIATOR,
            F_MLS_HANDSHAKE,
            &link_key,
        );

        let alice_lookup = move |dh: &[u8; ADDRESS_LEN]| {
            if *dh == alice_dest {
                Some(alice_pub)
            } else {
                None
            }
        };
        let bob_lookup =
            move |dh: &[u8; ADDRESS_LEN]| if *dh == bob_dest { Some(bob_pub) } else { None };

        // Before the handshake — the store is empty.
        assert!(store_a.mls_state_load(&bob_dest).unwrap().is_none());
        assert!(store_b.mls_state_load(&alice_dest).unwrap().is_none());

        let bob_acts = bob
            .on_link_message(
                link_id,
                link_key,
                min_crypto::LINK_DIR_INITIATOR,
                &wire_bundle,
                Some(alice_dest),
                &bob_pid,
                alice_lookup,
                &mut store_b,
            )
            .unwrap();
        // Bob is still a PendingResponder — the store is empty for bob.
        assert!(
            store_b.mls_state_load(&alice_dest).unwrap().is_none(),
            "bob's persist must happen ONLY on transition to Established"
        );

        let RatchetAction::SendOnLink {
            plain: response_kp, ..
        } = &bob_acts[0]
        else {
            unreachable!()
        };
        let wire_response = wrap_for_ratchet(
            response_kp,
            &link_id,
            min_crypto::LINK_DIR_RESPONDER,
            F_MLS_HANDSHAKE,
            &link_key,
        );

        let alice_acts = alice
            .on_link_message(
                link_id,
                link_key,
                min_crypto::LINK_DIR_RESPONDER,
                &wire_response,
                Some(bob_dest),
                &alice_pid,
                bob_lookup,
                &mut store_a,
            )
            .unwrap();
        // Alice → Established. Persist must happen.
        let row_a = store_a
            .mls_state_load(&bob_dest)
            .unwrap()
            .expect("alice persist after Established");
        assert_eq!(row_a.version, 1);
        assert!(!row_a.blob.is_empty());

        let RatchetAction::SendOnLink {
            plain: welcome_plain,
            ..
        } = &alice_acts[0]
        else {
            unreachable!()
        };
        let wire_welcome = wrap_for_ratchet(
            welcome_plain,
            &link_id,
            min_crypto::LINK_DIR_INITIATOR,
            F_MLS_HANDSHAKE,
            &link_key,
        );

        bob.on_link_message(
            link_id,
            link_key,
            min_crypto::LINK_DIR_INITIATOR,
            &wire_welcome,
            Some(alice_dest),
            &bob_pid,
            alice_lookup,
            &mut store_b,
        )
        .unwrap();
        // Bob → Established. Persist.
        let row_b = store_b
            .mls_state_load(&alice_dest)
            .unwrap()
            .expect("bob persist after Established");
        assert_eq!(row_b.version, 1);

        // encrypt_app → version++. The store is GUARANTEED UPDATED BEFORE the action —
        // if persist had not happened, the action would not have been returned to the caller.
        let _ = alice.encrypt_app(&bob_dest, b"hi", &mut store_a).unwrap();
        let row_a2 = store_a.mls_state_load(&bob_dest).unwrap().unwrap();
        assert_eq!(row_a2.version, 2, "encrypt must increment the version");
        assert_ne!(row_a2.blob, row_a.blob, "blob changed after encrypt");
    }

    /// A-S1-persist S4: e2e restart recovery.
    /// Alice/Bob handshake → exchange → snapshot of Alice in the store → drop
    /// Alice's registry → restore from the store → Alice continues encrypt/decrypt
    /// with Bob byte-for-byte.
    #[test]
    fn restart_recovery_continues_exchange() {
        let (alice_pid, alice_dest, alice_pub) = make("lxmf");
        let (bob_pid, bob_dest, bob_pub) = make("lxmf");
        let link_id = [0xABu8; 16];
        let link_key = [0xCDu8; 64];

        let mut alice = RatchetRegistry::new(alice_dest);
        let mut bob = RatchetRegistry::new(bob_dest);
        let mut store_a = min_store::Store::open_in_memory().unwrap();
        let mut store_b = min_store::Store::open_in_memory().unwrap();

        alice.start_initiator(bob_dest, &alice_pid).unwrap();
        let acts = alice
            .on_link_established_as_initiator(bob_dest, link_id)
            .unwrap();
        let RatchetAction::SendOnLink { plain: bundle, .. } = &acts[0] else {
            unreachable!()
        };
        let wire_bundle = wrap_for_ratchet(
            bundle,
            &link_id,
            min_crypto::LINK_DIR_INITIATOR,
            F_MLS_HANDSHAKE,
            &link_key,
        );

        let alice_lookup = move |dh: &[u8; ADDRESS_LEN]| {
            if *dh == alice_dest {
                Some(alice_pub)
            } else {
                None
            }
        };
        let bob_lookup =
            move |dh: &[u8; ADDRESS_LEN]| if *dh == bob_dest { Some(bob_pub) } else { None };

        let bob_acts = bob
            .on_link_message(
                link_id,
                link_key,
                min_crypto::LINK_DIR_INITIATOR,
                &wire_bundle,
                Some(alice_dest),
                &bob_pid,
                alice_lookup,
                &mut store_b,
            )
            .unwrap();
        let RatchetAction::SendOnLink { plain: rkp, .. } = &bob_acts[0] else {
            unreachable!()
        };
        let wire_response = wrap_for_ratchet(
            rkp,
            &link_id,
            min_crypto::LINK_DIR_RESPONDER,
            F_MLS_HANDSHAKE,
            &link_key,
        );

        let alice_acts = alice
            .on_link_message(
                link_id,
                link_key,
                min_crypto::LINK_DIR_RESPONDER,
                &wire_response,
                Some(bob_dest),
                &alice_pid,
                bob_lookup,
                &mut store_a,
            )
            .unwrap();
        let RatchetAction::SendOnLink { plain: welcome, .. } = &alice_acts[0] else {
            unreachable!()
        };
        let wire_welcome = wrap_for_ratchet(
            welcome,
            &link_id,
            min_crypto::LINK_DIR_INITIATOR,
            F_MLS_HANDSHAKE,
            &link_key,
        );
        bob.on_link_message(
            link_id,
            link_key,
            min_crypto::LINK_DIR_INITIATOR,
            &wire_welcome,
            Some(alice_dest),
            &bob_pid,
            alice_lookup,
            &mut store_b,
        )
        .unwrap();

        // Pre-restart exchange.
        let RatchetAction::SendOnLink { plain: ct1, .. } =
            alice.encrypt_app(&bob_dest, b"pre", &mut store_a).unwrap()
        else {
            unreachable!()
        };
        let wire_a1 = wrap_for_ratchet(
            &ct1,
            &link_id,
            min_crypto::LINK_DIR_INITIATOR,
            F_MLS_APP_MESSAGE,
            &link_key,
        );
        let bob_app = bob
            .on_link_message(
                link_id,
                link_key,
                min_crypto::LINK_DIR_INITIATOR,
                &wire_a1,
                Some(alice_dest),
                &bob_pid,
                alice_lookup,
                &mut store_b,
            )
            .unwrap();
        let RatchetAction::DecryptedApp { plaintext, .. } = &bob_app[0] else {
            unreachable!()
        };
        assert_eq!(plaintext, b"pre");

        // === RESTART Alice ===
        let row = store_a
            .mls_state_load(&bob_dest)
            .unwrap()
            .expect("alice persisted");
        drop(alice); // Emulates a cold start: the registry is destroyed.

        let mut alice_resumed = RatchetRegistry::new(alice_dest);
        alice_resumed
            .restore_established(bob_dest, &row.blob, link_id, row.version)
            .expect("restore");

        // Post-restart: Alice encrypt → Bob decrypts.
        let RatchetAction::SendOnLink { plain: ct2, .. } = alice_resumed
            .encrypt_app(&bob_dest, b"post-restart", &mut store_a)
            .unwrap()
        else {
            unreachable!()
        };
        let wire_a2 = wrap_for_ratchet(
            &ct2,
            &link_id,
            min_crypto::LINK_DIR_INITIATOR,
            F_MLS_APP_MESSAGE,
            &link_key,
        );
        let bob_app2 = bob
            .on_link_message(
                link_id,
                link_key,
                min_crypto::LINK_DIR_INITIATOR,
                &wire_a2,
                Some(alice_dest),
                &bob_pid,
                alice_lookup,
                &mut store_b,
            )
            .unwrap();
        let RatchetAction::DecryptedApp { plaintext, .. } = &bob_app2[0] else {
            unreachable!()
        };
        assert_eq!(plaintext, b"post-restart");

        // Bob → Alice also works (decrypt of the restored session).
        let RatchetAction::SendOnLink { plain: ct3, .. } = bob
            .encrypt_app(&alice_dest, b"bob-msg", &mut store_b)
            .unwrap()
        else {
            unreachable!()
        };
        let wire_b1 = wrap_for_ratchet(
            &ct3,
            &link_id,
            min_crypto::LINK_DIR_RESPONDER,
            F_MLS_APP_MESSAGE,
            &link_key,
        );
        let alice_app = alice_resumed
            .on_link_message(
                link_id,
                link_key,
                min_crypto::LINK_DIR_RESPONDER,
                &wire_b1,
                Some(bob_dest),
                &alice_pid,
                bob_lookup,
                &mut store_a,
            )
            .unwrap();
        let RatchetAction::DecryptedApp { plaintext, .. } = &alice_app[0] else {
            unreachable!()
        };
        assert_eq!(plaintext, b"bob-msg");

        // The version in the store grows monotonically.
        let row_final = store_a.mls_state_load(&bob_dest).unwrap().unwrap();
        assert!(
            row_final.version > row.version,
            "version should grow after post-restart ops"
        );
    }

    /// Contact-delete S2: remove clears the entry+link_to_dest for the peer,
    /// idempotent, does not touch neighbours.
    #[test]
    fn remove_drops_pending_and_links_for_peer() {
        let (alice_pid, alice_dest, _) = make("lxmf");
        let (_, bob_dest, _) = make("lxmf");
        let (_, eve_dest, _) = make("lxmf");
        let mut alice = RatchetRegistry::new(alice_dest);
        alice
            .start_initiator(bob_dest, &alice_pid)
            .expect("bob-start");
        alice
            .start_initiator(eve_dest, &alice_pid)
            .expect("eve-start");
        // Simulate a link_to_dest mapping (without a full handshake).
        alice.link_to_dest.insert([0x10; LINK_ID_LEN], bob_dest);
        alice.link_to_dest.insert([0x11; LINK_ID_LEN], bob_dest);
        alice.link_to_dest.insert([0x22; LINK_ID_LEN], eve_dest);

        assert!(alice.remove(&bob_dest));
        assert!(!alice.entries.contains_key(&bob_dest));
        assert_eq!(alice.link_to_dest.len(), 1, "both bob links removed");
        assert!(alice.link_to_dest.contains_key(&[0x22; 16]));
        assert!(alice.entries.contains_key(&eve_dest), "eve untouched");
        // Idempotent.
        assert!(!alice.remove(&bob_dest));
    }

    #[test]
    fn gc_expired_removes_old_pending() {
        let (alice_pid, alice_dest, _) = make("lxmf");
        let (_, bob_dest, _) = make("lxmf");
        let mut alice = RatchetRegistry::new(alice_dest);
        alice.start_initiator(bob_dest, &alice_pid).expect("start");
        // With Instant::now() (fresh) GC will not clear it.
        assert!(alice.gc_expired(Instant::now()).is_empty());
        // Swap started_at by hand: simulate "long ago".
        if let Some(Entry::PendingInitiator { started_at, .. }) = alice.entries.get_mut(&bob_dest) {
            *started_at = Instant::now() - Duration::from_secs(120);
        }
        let expired = alice.gc_expired(Instant::now());
        assert_eq!(expired, vec![(bob_dest, ExpiredBy::Ttl)]);
        assert!(!alice.is_established(&bob_dest));
    }

    /// §16.5 D5: the pending TTL measures one phase at a time — LR, then the
    /// handshake (restarted by the BUNDLE); the upgrade between them has a
    /// deadline of its own and the TTL sits it out. An LR phase and an upgrade
    /// that each fit their window no longer sum past it, and the sweep does
    /// not overtake the upgrade's own failure.
    #[test]
    fn the_pending_ttl_restarts_on_the_proved_link_and_on_the_bundle() {
        let (alice_pid, alice_dest, _) = make("lxmf");
        let (_, bob_dest, _) = make("lxmf");
        let mut alice = RatchetRegistry::new(alice_dest);
        alice.start_initiator(bob_dest, &alice_pid).expect("start");
        let age = |alice: &mut RatchetRegistry, secs: u64| {
            if let Some(Entry::PendingInitiator { started_at, .. }) =
                alice.entries.get_mut(&bob_dest)
            {
                *started_at = Instant::now() - Duration::from_secs(secs);
            }
        };
        // LR phase took 25 s, the upgrade 25 s more.
        age(&mut alice, 25);
        alice.note_link_proved(&bob_dest);
        let later = Instant::now() + Duration::from_secs(25);
        assert!(
            alice.gc_expired(later).is_empty(),
            "the upgrade was counted into the LR phase's window"
        );
        let deadline = min_ratchet::link_upgrade::LINK_PQ_UPGRADE_DEADLINE;
        assert!(
            alice
                .gc_expired(Instant::now() + deadline + Duration::from_secs(1))
                .is_empty(),
            "the sweep raced the upgrade's own deadline"
        );
        // The upgrade took its whole deadline; the BUNDLE opens a fresh window.
        age(&mut alice, 29);
        alice
            .on_link_established_as_initiator(bob_dest, [0x61; 16])
            .expect("BUNDLE");
        let later = Instant::now() + Duration::from_secs(5);
        assert!(
            alice.gc_expired(later).is_empty(),
            "the handshake inherited what the upgrade left of the window"
        );
    }

    /// `COLD-START-STALL-UNDER-LOSS`: a stage that exhausted its retransmits is dead —
    /// and is dropped at once, instead of sitting out `RATCHET_PENDING_TTL`.
    ///
    /// The test has two arms on purpose: with fail-fast switched off the entry must
    /// remain. These exact 23 s between "the stage gave up" (7 s) and "TTL expired"
    /// (30 s) were the window in which every send got `AlreadyInFlight`,
    /// and the run went silent.
    #[test]
    fn exhausted_handshake_stage_expires_before_ttl() {
        let (alice_pid, alice_dest, _) = make("lxmf");
        let (_, bob_dest, _) = make("lxmf");
        let link_id = [0xE1u8; LINK_ID_LEN];

        let arm = |fail_fast: bool| {
            let mut alice = RatchetRegistry::new(alice_dest);
            alice.set_handshake_fail_fast(fail_fast);
            alice.start_initiator(bob_dest, &alice_pid).expect("start");
            // Post-LP initiator: Link up, BUNDLE sent, retransmits
            // exhausted, last window passed. `started_at` is FRESH — the TTL has nothing
            // to do with it, and that is exactly what distinguishes the arms.
            let now = Instant::now();
            if let Some(Entry::PendingInitiator {
                link_id: lid,
                bundle_plain,
                last_hs_sent,
                hs_attempts,
                started_at,
                ..
            }) = alice.entries.get_mut(&bob_dest)
            {
                *lid = Some(link_id);
                *bundle_plain = Some(vec![0xAA; 8]);
                *hs_attempts = HS_RETRANSMIT_MAX_ATTEMPTS;
                *last_hs_sent = now
                    - HS_RETRANSMIT_BASE * (1u32 << (HS_RETRANSMIT_MAX_ATTEMPTS - 1))
                    - Duration::from_millis(1);
                *started_at = now;
            }
            alice.link_to_dest.insert(link_id, bob_dest);
            let expired = alice.gc_expired(now);
            (expired, alice.hs_exhausted(), alice)
        };

        let (expired_on, counted_on, reg_on) = arm(true);
        assert_eq!(
            expired_on,
            vec![(bob_dest, ExpiredBy::StageExhausted)],
            "a stage that exhausted its retransmits must be removed before TTL, and the reason \
                must differ from TTL — the UI decides from it whether to show an error"
        );
        assert_eq!(
            counted_on, 1,
            "the counter must distinguish the removal reason"
        );
        assert!(
            !reg_on.link_to_dest.contains_key(&link_id),
            "the mapping of a removed link must not outlive the record"
        );

        let (expired_off, counted_off, _) = arm(false);
        assert!(
            expired_off.is_empty(),
            "with fail-fast disabled the record must sit until TTL — this is the counterfactual \
                arm"
        );
        assert_eq!(counted_off, 0);

        // The third arm is the delay. It is also the fake measurement arm (dropping at roughly
        // the same time the TTL would have) and the margin for slow channels, where
        // the peer's reply physically does not make it within the stage window.
        let mut with_grace = RatchetRegistry::new(alice_dest);
        with_grace.set_handshake_stage_grace(Duration::from_secs(18));
        with_grace
            .start_initiator(bob_dest, &alice_pid)
            .expect("start");
        let now = Instant::now();
        if let Some(Entry::PendingInitiator {
            link_id: lid,
            bundle_plain,
            last_hs_sent,
            hs_attempts,
            started_at,
            ..
        }) = with_grace.entries.get_mut(&bob_dest)
        {
            *lid = Some(link_id);
            *bundle_plain = Some(vec![0xAA; 8]);
            *hs_attempts = HS_RETRANSMIT_MAX_ATTEMPTS;
            *last_hs_sent = now
                - HS_RETRANSMIT_BASE * (1u32 << (HS_RETRANSMIT_MAX_ATTEMPTS - 1))
                - Duration::from_millis(1);
            *started_at = now;
        }
        assert!(
            with_grace.gc_expired(now).is_empty(),
            "with a delay the record must live on: the stage window is not closed yet"
        );
    }

    /// A-S4c2-link-reuse: the Link died during the handshake → PendingAborted,
    /// entry removed (a repeat establish is possible at once, without the TTL wait).
    #[test]
    fn on_link_closed_pending_aborts_and_allows_restart() {
        let (alice_pid, alice_dest, _) = make("lxmf");
        let (_, bob_dest, _) = make("lxmf");
        let link_id = [0xA1u8; 16];
        let mut alice = RatchetRegistry::new(alice_dest);
        alice.start_initiator(bob_dest, &alice_pid).expect("start");
        alice
            .on_link_established_as_initiator(bob_dest, link_id)
            .expect("link established");

        assert_eq!(
            alice.on_link_closed(&link_id),
            Some(LinkClosedOutcome::PendingAborted {
                dest_hash: bob_dest
            })
        );
        assert!(alice.dest_for_link(&link_id).is_none());
        // Idempotence.
        assert_eq!(alice.on_link_closed(&link_id), None);
        // Entry removed → a repeat start_initiator does NOT fail with "already in Pending".
        alice
            .start_initiator(bob_dest, &alice_pid)
            .expect("restart after abort");
    }

    /// SIM-FIND-9: a pre-LP PendingInitiator (link_id: None) — an orphan after the
    /// death of its LR by TTL — is removed by clear_orphaned_initiator, and a repeat
    /// start_initiator works at once (does not wait for the 30s gc). Post-LP (link_id:
    /// Some) is NOT removed (BUNDLE in flight).
    #[test]
    fn clear_orphaned_initiator_pre_lp_only() {
        let (alice_pid, alice_dest, _) = make("lxmf");
        let (_, bob_dest, _) = make("lxmf");
        let mut alice = RatchetRegistry::new(alice_dest);

        // Pre-LP: removed, re-init works.
        assert_eq!(
            alice.start_initiator(bob_dest, &alice_pid).unwrap(),
            StartInitiator::Started
        );
        // ANNOUNCE-A5: a repeat attempt while a handshake is alive — a no-op, not a
        // refusal. After the slim-down, announce-driven resume routinely lands in the window
        // of the first contact (bundle fetch + handshake), and "already in flight"
        // means "already being done", not "broken".
        assert_eq!(
            alice.start_initiator(bob_dest, &alice_pid).unwrap(),
            StartInitiator::AlreadyInFlight
        );
        assert!(alice.clear_orphaned_initiator(&bob_dest));
        alice
            .start_initiator(bob_dest, &alice_pid)
            .expect("after clear the orphan is removed — init goes through");

        // Post-LP (link_id set, BUNDLE in flight): NOT removed.
        alice
            .on_link_established_as_initiator(bob_dest, [0x77; 16])
            .unwrap();
        assert!(!alice.clear_orphaned_initiator(&bob_dest));
        assert!(alice.dest_for_link(&[0x77; 16]).is_some());
    }

    /// A-S4c2-link-reuse: the Link died under an Established session → EstablishedDetached,
    /// the in-memory entry removed, but the persisted snapshot stays ⇒ restore on a
    /// NEW Link continues the exchange (mirror of the production restore-LR path).
    #[test]
    fn on_link_closed_established_detaches_then_restores_on_new_link() {
        let (alice_pid, alice_dest, alice_pub) = make("lxmf");
        let (bob_pid, bob_dest, bob_pub) = make("lxmf");
        let link_id = [0xABu8; 16];
        let link_key = [0xCDu8; 64];

        let mut alice = RatchetRegistry::new(alice_dest);
        let mut bob = RatchetRegistry::new(bob_dest);
        let mut store_a = min_store::Store::open_in_memory().unwrap();
        let mut store_b = min_store::Store::open_in_memory().unwrap();

        let alice_lookup = move |dh: &[u8; ADDRESS_LEN]| {
            if *dh == alice_dest {
                Some(alice_pub)
            } else {
                None
            }
        };
        let bob_lookup =
            move |dh: &[u8; ADDRESS_LEN]| if *dh == bob_dest { Some(bob_pub) } else { None };

        // Full handshake (pattern persist_after_each_state_mutation).
        alice.start_initiator(bob_dest, &alice_pid).unwrap();
        let acts = alice
            .on_link_established_as_initiator(bob_dest, link_id)
            .unwrap();
        let RatchetAction::SendOnLink {
            plain: bundle_req, ..
        } = &acts[0]
        else {
            unreachable!()
        };
        let wire = wrap_for_ratchet(
            bundle_req,
            &link_id,
            min_crypto::LINK_DIR_INITIATOR,
            F_MLS_HANDSHAKE,
            &link_key,
        );
        let bob_acts = bob
            .on_link_message(
                link_id,
                link_key,
                min_crypto::LINK_DIR_INITIATOR,
                &wire,
                Some(alice_dest),
                &bob_pid,
                alice_lookup,
                &mut store_b,
            )
            .unwrap();
        let RatchetAction::SendOnLink {
            plain: response_kp, ..
        } = &bob_acts[0]
        else {
            unreachable!()
        };
        let wire = wrap_for_ratchet(
            response_kp,
            &link_id,
            min_crypto::LINK_DIR_RESPONDER,
            F_MLS_HANDSHAKE,
            &link_key,
        );
        let alice_acts = alice
            .on_link_message(
                link_id,
                link_key,
                min_crypto::LINK_DIR_RESPONDER,
                &wire,
                Some(bob_dest),
                &alice_pid,
                bob_lookup,
                &mut store_a,
            )
            .unwrap();
        let RatchetAction::SendOnLink {
            plain: welcome_plain,
            ..
        } = &alice_acts[0]
        else {
            unreachable!()
        };
        let wire = wrap_for_ratchet(
            welcome_plain,
            &link_id,
            min_crypto::LINK_DIR_INITIATOR,
            F_MLS_HANDSHAKE,
            &link_key,
        );
        bob.on_link_message(
            link_id,
            link_key,
            min_crypto::LINK_DIR_INITIATOR,
            &wire,
            Some(alice_dest),
            &bob_pid,
            alice_lookup,
            &mut store_b,
        )
        .unwrap();
        assert!(alice.is_established(&bob_dest));
        assert!(bob.is_established(&alice_dest));

        // The Link dies (STALE / LINKCLOSE) — both sides detach.
        assert_eq!(
            alice.on_link_closed(&link_id),
            Some(LinkClosedOutcome::EstablishedDetached {
                dest_hash: bob_dest
            })
        );
        assert_eq!(
            bob.on_link_closed(&link_id),
            Some(LinkClosedOutcome::EstablishedDetached {
                dest_hash: alice_dest
            })
        );
        assert!(!alice.is_established(&bob_dest));
        assert!(!bob.is_established(&alice_dest));
        assert!(alice.dest_for_link(&link_id).is_none());
        assert_eq!(alice.on_link_closed(&link_id), None, "idempotent");

        // The persisted snapshot survived the detach → restore on a NEW Link
        // (production: restore-LR fast path) and the exchange continues.
        let new_link_id = [0xEEu8; 16];
        let new_link_key = [0x42u8; 64];
        let row_a = store_a.mls_state_load(&bob_dest).unwrap().expect("snap-a");
        alice
            .restore_established(bob_dest, &row_a.blob, new_link_id, row_a.version)
            .expect("alice restore");
        let row_b = store_b
            .mls_state_load(&alice_dest)
            .unwrap()
            .expect("snap-b");
        bob.restore_established(alice_dest, &row_b.blob, new_link_id, row_b.version)
            .expect("bob restore");

        let RatchetAction::SendOnLink { plain: app_ct, .. } = alice
            .encrypt_app(&bob_dest, b"after-detach", &mut store_a)
            .expect("encrypt after restore")
        else {
            panic!()
        };
        let wire = wrap_for_ratchet(
            &app_ct,
            &new_link_id,
            min_crypto::LINK_DIR_INITIATOR,
            F_MLS_APP_MESSAGE,
            &new_link_key,
        );
        let bob_app = bob
            .on_link_message(
                new_link_id,
                new_link_key,
                min_crypto::LINK_DIR_INITIATOR,
                &wire,
                Some(alice_dest),
                &bob_pid,
                alice_lookup,
                &mut store_b,
            )
            .expect("bob decrypt after restore");
        let RatchetAction::DecryptedApp { plaintext, .. } = &bob_app[0] else {
            panic!()
        };
        assert_eq!(plaintext, b"after-detach");
    }

    /// A-S4c2-link-reuse: the death of an OLD Link does not kill an entry already
    /// rebound to a newer Link (responder re-bundle rebind); only the stale
    /// link_to_dest mapping is cleaned up.
    #[test]
    fn on_link_closed_stale_link_does_not_kill_rebound_entry() {
        let (alice_pid, alice_dest, _) = make("lxmf");
        let (bob_pid, bob_dest, _) = make("lxmf");
        let link1 = [0x01u8; 16];
        let key1 = [0x11u8; 64];
        let link2 = [0x02u8; 16];
        let key2 = [0x22u8; 64];
        let mut bob = RatchetRegistry::new(bob_dest);
        let mut store_b = min_store::Store::open_in_memory().unwrap();
        let no_lookup = |_: &[u8; ADDRESS_LEN]| -> Option<[u8; 32]> { None };

        // BUNDLE_REQUEST on link1 (alice attempt #1, will die).
        let mut alice1 = RatchetRegistry::new(alice_dest);
        alice1.start_initiator(bob_dest, &alice_pid).unwrap();
        let acts = alice1
            .on_link_established_as_initiator(bob_dest, link1)
            .unwrap();
        let RatchetAction::SendOnLink { plain, .. } = &acts[0] else {
            unreachable!()
        };
        let wire1 = wrap_for_ratchet(
            plain,
            &link1,
            min_crypto::LINK_DIR_INITIATOR,
            F_MLS_HANDSHAKE,
            &key1,
        );
        bob.on_link_message(
            link1,
            key1,
            min_crypto::LINK_DIR_INITIATOR,
            &wire1,
            Some(alice_dest),
            &bob_pid,
            no_lookup,
            &mut store_b,
        )
        .unwrap();

        // Re-bundle on link2 (alice after restart) — entry rebound to link2.
        let mut alice2 = RatchetRegistry::new(alice_dest);
        alice2.start_initiator(bob_dest, &alice_pid).unwrap();
        let acts = alice2
            .on_link_established_as_initiator(bob_dest, link2)
            .unwrap();
        let RatchetAction::SendOnLink { plain, .. } = &acts[0] else {
            unreachable!()
        };
        let wire2 = wrap_for_ratchet(
            plain,
            &link2,
            min_crypto::LINK_DIR_INITIATOR,
            F_MLS_HANDSHAKE,
            &key2,
        );
        bob.on_link_message(
            link2,
            key2,
            min_crypto::LINK_DIR_INITIATOR,
            &wire2,
            Some(alice_dest),
            &bob_pid,
            no_lookup,
            &mut store_b,
        )
        .unwrap();

        // The old link1 dies: the entry (rebound to link2) is NOT touched.
        assert_eq!(bob.on_link_closed(&link1), None);
        assert!(
            bob.dest_for_link(&link1).is_none(),
            "stale mapping cleaned up"
        );
        assert_eq!(
            bob.dest_for_link(&link2),
            Some(alice_dest),
            "the current mapping is alive"
        );
        // The live link2 dies → PendingResponder honestly aborts.
        assert_eq!(
            bob.on_link_closed(&link2),
            Some(LinkClosedOutcome::PendingAborted {
                dest_hash: alice_dest
            })
        );
    }

    // ---- rotate (several sessions per peer): helpers + tests ----

    /// The side of the rotate tests: registry + identity + store.
    struct Side {
        reg: RatchetRegistry,
        pid: PrivateIdentity,
        dest: [u8; ADDRESS_LEN],
        pub32: [u8; 32],
        store: min_store::Store,
    }

    fn side() -> Side {
        let (pid, dest, pub32) = make("lxmf");
        Side {
            reg: RatchetRegistry::new(dest),
            pid,
            dest,
            pub32,
            store: min_store::Store::open_in_memory().expect("store"),
        }
    }

    fn lookup_for(s: &Side) -> impl Fn(&[u8; ADDRESS_LEN]) -> Option<[u8; 32]> {
        let (d, p) = (s.dest, s.pub32);
        move |dh: &[u8; ADDRESS_LEN]| if *dh == d { Some(p) } else { None }
    }

    /// Full handshake init→resp over (link_id, link_key). The wire flow
    /// is identical for vanilla and rotate (resp already Established) — the difference
    /// is only in the internal path (PendingResponder vs rekey slot).
    fn run_handshake(init: &mut Side, resp: &mut Side, link_id: [u8; 16], link_key: [u8; 64]) {
        let racts = run_handshake_to_welcome(init, resp, link_id, link_key).expect("resp welcome");
        assert!(matches!(
            racts[0],
            RatchetAction::Established {
                role: LinkRole::Responder,
                ..
            }
        ));
    }

    /// [`run_handshake`] up to the responder's WELCOME, whose result is
    /// returned instead of asserted (TASK-261: it can fail on a locked store).
    fn run_handshake_to_welcome(
        init: &mut Side,
        resp: &mut Side,
        link_id: [u8; 16],
        link_key: [u8; 64],
    ) -> Result<Vec<RatchetAction>, RatchetSessionError> {
        init.reg
            .start_initiator(resp.dest, &init.pid)
            .expect("start");
        let acts = init
            .reg
            .on_link_established_as_initiator(resp.dest, link_id)
            .expect("lp");
        let RatchetAction::SendOnLink { plain: bundle, .. } = &acts[0] else {
            panic!()
        };
        let wire = wrap_for_ratchet(
            bundle,
            &link_id,
            min_crypto::LINK_DIR_INITIATOR,
            F_MLS_HANDSHAKE,
            &link_key,
        );
        let racts = resp
            .reg
            .on_link_message(
                link_id,
                link_key,
                min_crypto::LINK_DIR_INITIATOR,
                &wire,
                Some(init.dest),
                &resp.pid,
                lookup_for(init),
                &mut resp.store,
            )
            .expect("resp bundle");
        let RatchetAction::SendOnLink {
            plain: response, ..
        } = &racts[0]
        else {
            panic!()
        };
        let wire = wrap_for_ratchet(
            response,
            &link_id,
            min_crypto::LINK_DIR_RESPONDER,
            F_MLS_HANDSHAKE,
            &link_key,
        );
        let iacts = init
            .reg
            .on_link_message(
                link_id,
                link_key,
                min_crypto::LINK_DIR_RESPONDER,
                &wire,
                Some(resp.dest),
                &init.pid,
                lookup_for(resp),
                &mut init.store,
            )
            .expect("init response");
        let RatchetAction::SendOnLink { plain: welcome, .. } = &iacts[0] else {
            panic!()
        };
        assert!(matches!(
            iacts[1],
            RatchetAction::Established {
                role: LinkRole::Initiator,
                ..
            }
        ));
        let wire = wrap_for_ratchet(
            welcome,
            &link_id,
            min_crypto::LINK_DIR_INITIATOR,
            F_MLS_HANDSHAKE,
            &link_key,
        );
        resp.reg.on_link_message(
            link_id,
            link_key,
            min_crypto::LINK_DIR_INITIATOR,
            &wire,
            Some(init.dest),
            &resp.pid,
            lookup_for(init),
            &mut resp.store,
        )
    }

    /// App message sender→receiver: encrypt → wire → decrypt, byte-assert.
    fn exchange(
        sender: &mut Side,
        receiver: &mut Side,
        link_id: [u8; 16],
        link_key: [u8; 64],
        sender_dir: u8,
        msg: &[u8],
    ) {
        let RatchetAction::SendOnLink {
            plain: ct,
            link_id: lid,
            ..
        } = sender
            .reg
            .encrypt_app(&receiver.dest, msg, &mut sender.store)
            .expect("encrypt")
        else {
            panic!()
        };
        assert_eq!(lid, link_id, "encrypt must go over the expected link");
        let wire = wrap_for_ratchet(&ct, &link_id, sender_dir, F_MLS_APP_MESSAGE, &link_key);
        let acts = receiver
            .reg
            .on_link_message(
                link_id,
                link_key,
                sender_dir,
                &wire,
                Some(sender.dest),
                &receiver.pid,
                lookup_for(sender),
                &mut receiver.store,
            )
            .expect("decrypt");
        let RatchetAction::DecryptedApp {
            plaintext,
            dest_hash,
        } = &acts[0]
        else {
            panic!()
        };
        assert_eq!(*dest_hash, sender.dest);
        assert_eq!(plaintext, msg);
    }

    /// Opens a rekey slot on `a`: a "reinstalled" B (fresh registry,
    /// same identity) sends BUNDLE_REQUEST on (link2, key2); the rotate does NOT
    /// complete.
    fn open_rekey_slot(a: &mut Side, b: &Side, link2: [u8; LINK_ID_LEN], key2: [u8; 64]) {
        let mut b2 = RatchetRegistry::new(b.dest);
        b2.start_initiator(a.dest, &b.pid).unwrap();
        let acts = b2.on_link_established_as_initiator(a.dest, link2).unwrap();
        let RatchetAction::SendOnLink { plain: bundle, .. } = &acts[0] else {
            panic!()
        };
        let wire = wrap_for_ratchet(
            bundle,
            &link2,
            min_crypto::LINK_DIR_INITIATOR,
            F_MLS_HANDSHAKE,
            &key2,
        );
        let racts = a
            .reg
            .on_link_message(
                link2,
                key2,
                min_crypto::LINK_DIR_INITIATOR,
                &wire,
                Some(b.dest),
                &a.pid,
                lookup_for(b),
                &mut a.store,
            )
            .expect("bundle → rekey slot");
        assert!(
            matches!(racts[0], RatchetAction::SendOnLink { .. }),
            "expected RESPONSE_AND_KP"
        );
    }

    /// `PKT-F12`, a measurement instead of a derivation. The secure packet overhead is fixed and
    /// does NOT fit in the `min_packet::mtu` budget: even an empty body gives 206 B,
    /// and the gate `sender::SECURE_BODY_LXMF_MAX` (440 B of body) — 647 B of its own wire
    /// and 671 B relayed at MTU 500.
    ///
    /// The test does not "check a formula", it pins the number: while it is here, the claim
    /// "there is no MTU guard because the stack does not fit in the MTU" is checkable, not
    /// an excuse. If the MLS version or the Link suite shifts, the test fails
    /// and forces the derivation to be recomputed, not inherited.
    #[test]
    fn secure_path_overhead_is_measured() {
        use min_packet::mtu;

        let mut a = side();
        let mut b = side();
        let (link1, key1) = ([0x01u8; 16], [0x11u8; 64]);
        run_handshake(&mut a, &mut b, link1, key1);

        let mut overheads = Vec::new();
        for body in [0usize, 1, 100, crate::sender::SECURE_BODY_LXMF_MAX] {
            let msg = vec![0x5Au8; body];
            let RatchetAction::SendOnLink { plain: ct, .. } = a
                .reg
                .encrypt_app(&b.dest, &msg, &mut a.store)
                .expect("encrypt")
            else {
                panic!()
            };
            let wire = crate::sender::build_ratchet_datapacket(
                &ct,
                &link1,
                min_crypto::LINK_DIR_INITIATOR,
                F_MLS_APP_MESSAGE,
                &key1,
            );
            overheads.push(wire.len() - body);
        }
        // The overhead does not depend on the body size (±1 B — the length varint in MLS).
        let min_ovh = *overheads.iter().min().unwrap();
        let max_ovh = *overheads.iter().max().unwrap();
        assert_eq!((min_ovh, max_ovh), (206, 207), "secure-path overhead");

        // What it adds up from — we do not guess, we break it down.
        let non_mls = mtu::HEADER_MINSIZE_LINK + mtu::LINK_ENVELOPE_OVERHEAD;
        assert_eq!((min_ovh - non_mls, max_ovh - non_mls), (145, 146), "MLS");
        // `PKT-F21`: the constant by which a retry tells "the frame could still have gone
        // as one packet" from "this frame was carried as a Resource" — the UPPER bound
        // of the same measurement, not a separate number.
        assert_eq!(max_ovh - non_mls, MLS_APP_OVERHEAD_MAX);

        // Verdict: the 440 B body gate pushes the relayed packet past the MTU.
        let relayed_at_gate = crate::sender::SECURE_BODY_LXMF_MAX + max_ovh + mtu::RELAY_GROWTH;
        assert_eq!(relayed_at_gate, 671);
        assert!(relayed_at_gate > mtu::MTU);

        // How much body really fits within the MTU — what the gate WOULD BE if the size
        // were decided by the budget rather than convenience. 268 B of body with a 127-byte
        // empty LXMF — is ≈141 bytes of user text.
        let honest_body_max = mtu::LINK_MDU - (max_ovh - non_mls);
        assert_eq!(honest_body_max, 268);
        assert!(honest_body_max < crate::sender::SECURE_BODY_LXMF_MAX);
    }

    /// Rotate happy path: B loses its state (reinstall, same identity) and
    /// re-initiates; A (Established) opens a rekey slot, the rotate
    /// completes — both sides on the new session, A's version chain
    /// continued (not reset).
    #[test]
    fn rebundle_while_established_rotates_session() {
        let mut a = side();
        let mut b = side();
        let (link1, key1) = ([0x01u8; 16], [0x11u8; 64]);
        run_handshake(&mut a, &mut b, link1, key1);
        exchange(
            &mut a,
            &mut b,
            link1,
            key1,
            min_crypto::LINK_DIR_INITIATOR,
            b"old-session",
        );
        let ver_before = a.store.mls_state_load(&b.dest).unwrap().unwrap().version;

        // B "reinstalled": same identity, fresh registry + store.
        b.reg = RatchetRegistry::new(b.dest);
        b.store = min_store::Store::open_in_memory().unwrap();

        let (link2, key2) = ([0x02u8; 16], [0x22u8; 64]);
        run_handshake(&mut b, &mut a, link2, key2);
        assert!(a.reg.is_established(&b.dest));
        assert!(b.reg.is_established(&a.dest));

        // The new session works both ways (B = Initiator on link2).
        exchange(
            &mut b,
            &mut a,
            link2,
            key2,
            min_crypto::LINK_DIR_INITIATOR,
            b"fresh-b-to-a",
        );
        exchange(
            &mut a,
            &mut b,
            link2,
            key2,
            min_crypto::LINK_DIR_RESPONDER,
            b"fresh-a-to-b",
        );

        let ver_after = a.store.mls_state_load(&b.dest).unwrap().unwrap().version;
        assert!(
            ver_after > ver_before,
            "CAS chain continued: {ver_after} > {ver_before}"
        );
    }

    /// Anti-DoS: the rekey slot is open (bundle accepted), the rotate is NOT complete —
    /// the old session keeps working both ways.
    #[test]
    fn pending_rekey_does_not_disturb_established_session() {
        let mut a = side();
        let mut b = side();
        let (link1, key1) = ([0x01u8; 16], [0x11u8; 64]);
        run_handshake(&mut a, &mut b, link1, key1);
        open_rekey_slot(&mut a, &b, [0x02u8; 16], [0x22u8; 64]);

        assert!(a.reg.is_established(&b.dest), "session alive on rekey");
        exchange(
            &mut a,
            &mut b,
            link1,
            key1,
            min_crypto::LINK_DIR_INITIATOR,
            b"still-alive",
        );
        exchange(
            &mut b,
            &mut a,
            link1,
            key1,
            min_crypto::LINK_DIR_RESPONDER,
            b"reverse-ok",
        );
    }

    /// MITM reject on rotate: an attacker with a FOREIGN identity claims b.dest and
    /// drives the handshake to WELCOME → identity binding cuts it, `Err`
    /// (NOT a Failed event), the rekey slot is dropped, the old session untouched.
    #[test]
    fn rekey_identity_binding_mismatch_keeps_old_session() {
        let mut a = side();
        let mut b = side();
        let (link1, key1) = ([0x01u8; 16], [0x11u8; 64]);
        run_handshake(&mut a, &mut b, link1, key1);

        let attacker_pid = PrivateIdentity::generate();
        let mut attacker_hs =
            HandshakeInitiator::new(Identity::from_min_identity(&attacker_pid).unwrap(), b.dest);
        let bundle = attacker_hs.start().unwrap();
        let (link2, key2) = ([0x02u8; 16], [0x22u8; 64]);
        let wire = wrap_for_ratchet(
            &bundle,
            &link2,
            min_crypto::LINK_DIR_INITIATOR,
            F_MLS_HANDSHAKE,
            &key2,
        );
        let racts = a
            .reg
            .on_link_message(
                link2,
                key2,
                min_crypto::LINK_DIR_INITIATOR,
                &wire,
                Some(b.dest),
                &a.pid,
                lookup_for(&b),
                &mut a.store,
            )
            .expect("bundle opens the rekey slot");
        let RatchetAction::SendOnLink {
            plain: response, ..
        } = &racts[0]
        else {
            panic!()
        };
        let welcome = attacker_hs.on_response(response).unwrap();
        let wire = wrap_for_ratchet(
            &welcome,
            &link2,
            min_crypto::LINK_DIR_INITIATOR,
            F_MLS_HANDSHAKE,
            &key2,
        );
        let err = a
            .reg
            .on_link_message(
                link2,
                key2,
                min_crypto::LINK_DIR_INITIATOR,
                &wire,
                Some(b.dest),
                &a.pid,
                lookup_for(&b),
                &mut a.store,
            )
            .unwrap_err();
        assert!(
            err.to_string().contains("identity-binding"),
            "expected MITM-reject, got: {err}"
        );
        assert!(
            a.reg.dest_for_link(&link2).is_none(),
            "rekey mapping removed"
        );
        assert!(a.reg.is_established(&b.dest), "the old session untouched");
        exchange(
            &mut a,
            &mut b,
            link1,
            key1,
            min_crypto::LINK_DIR_INITIATOR,
            b"survived-mitm",
        );
    }

    /// A stale rekey slot is gc-cleaned SILENTLY: it does not get into the returned
    /// Vec (no false Failed), the session stays working.
    #[test]
    fn gc_clears_expired_rekey_silently() {
        let mut a = side();
        let mut b = side();
        let (link1, key1) = ([0x01u8; 16], [0x11u8; 64]);
        run_handshake(&mut a, &mut b, link1, key1);
        let (link2, key2) = ([0x02u8; 16], [0x22u8; 64]);
        open_rekey_slot(&mut a, &b, link2, key2);

        let Some(Entry::Established { rekey, .. }) = a.reg.entries.get_mut(&b.dest) else {
            panic!("expected Established with rekey")
        };
        rekey.as_mut().expect("slot").started_at = Instant::now() - Duration::from_secs(120);

        let expired = a.reg.gc_expired(Instant::now());
        assert!(
            expired.is_empty(),
            "silent clear, without Failed: {expired:?}"
        );
        assert!(matches!(
            a.reg.entries.get(&b.dest),
            Some(Entry::Established { rekey: None, .. })
        ));
        assert!(a.reg.dest_for_link(&link2).is_none(), "mapping cleaned up");
        exchange(
            &mut a,
            &mut b,
            link1,
            key1,
            min_crypto::LINK_DIR_INITIATOR,
            b"after-gc",
        );
    }

    /// The death of a rekey Link cleans ONLY the slot (silently, `None`); the death
    /// of the Established Link takes the entry down together with the unfinished rekey and its
    /// mapping.
    #[test]
    fn on_link_closed_rekey_aware() {
        // 1) the rekey link dies → slot dropped, session alive.
        let mut a = side();
        let mut b = side();
        let (link1, key1) = ([0x01u8; 16], [0x11u8; 64]);
        run_handshake(&mut a, &mut b, link1, key1);
        let (link2, key2) = ([0x02u8; 16], [0x22u8; 64]);
        open_rekey_slot(&mut a, &b, link2, key2);

        assert_eq!(a.reg.on_link_closed(&link2), None);
        assert!(a.reg.dest_for_link(&link2).is_none());
        assert!(matches!(
            a.reg.entries.get(&b.dest),
            Some(Entry::Established { rekey: None, .. })
        ));
        exchange(
            &mut a,
            &mut b,
            link1,
            key1,
            min_crypto::LINK_DIR_INITIATOR,
            b"rekey-link-died",
        );

        // 2) the established link dies with a pending rekey → detach, both
        // mappings cleaned up.
        open_rekey_slot(&mut a, &b, link2, key2);
        assert_eq!(
            a.reg.on_link_closed(&link1),
            Some(LinkClosedOutcome::EstablishedDetached { dest_hash: b.dest })
        );
        assert!(!a.reg.is_established(&b.dest));
        assert!(a.reg.dest_for_link(&link1).is_none());
        assert!(
            a.reg.dest_for_link(&link2).is_none(),
            "rekey mapping cleaned up together with the entry"
        );
    }

    /// The vanilla responder path with an ALREADY existing store row (our restart
    /// before restore + peer reinstall): persist continues the version chain
    /// instead of RollbackDetected(expected=0 vs stored=N).
    #[test]
    fn responder_with_preexisting_row_continues_version_chain() {
        let mut a = side();
        let mut b = side();
        let (link1, key1) = ([0x01u8; 16], [0x11u8; 64]);
        run_handshake(&mut a, &mut b, link1, key1);
        let ver_before = a.store.mls_state_load(&b.dest).unwrap().unwrap().version;

        // A restarts (registry empty, store has the row); B is reinstalled.
        a.reg = RatchetRegistry::new(a.dest);
        b.reg = RatchetRegistry::new(b.dest);
        b.store = min_store::Store::open_in_memory().unwrap();

        let (link2, key2) = ([0x02u8; 16], [0x22u8; 64]);
        // Before the fix: A failed with RollbackDetected on persisting WELCOME-Established.
        run_handshake(&mut b, &mut a, link2, key2);
        assert!(a.reg.is_established(&b.dest));
        assert!(b.reg.is_established(&a.dest));
        let ver_after = a.store.mls_state_load(&b.dest).unwrap().unwrap().version;
        assert!(ver_after > ver_before);
        exchange(
            &mut b,
            &mut a,
            link2,
            key2,
            min_crypto::LINK_DIR_INITIATOR,
            b"post-restart-rotate",
        );
    }

    /// A parseable MLS ciphertext from a FOREIGN group — exactly the shape in which
    /// the divergence arrives: the peer rebuilt the session from scratch and writes from it, and
    /// does not send a BUNDLE_REQUEST, because it considers itself healthy.
    fn ciphertext_from_a_foreign_session() -> Vec<u8> {
        let (mut ghost, mut phantom) = (side(), side());
        let (lid, key) = ([0x77u8; 16], [0x88u8; 64]);
        run_handshake(&mut ghost, &mut phantom, lid, key);
        let RatchetAction::SendOnLink { plain: ct, .. } = ghost
            .reg
            .encrypt_app(&phantom.dest, b"from another session", &mut ghost.store)
            .expect("encrypt")
        else {
            panic!("encrypt_app must return SendOnLink")
        };
        ct
    }

    /// Feed `ct` to Bob as if it had arrived over Alice's link.
    fn feed_as_if_from(
        bob: &mut Side,
        alice: &Side,
        link_id: [u8; 16],
        link_key: [u8; 64],
        ct: &[u8],
    ) -> Result<Vec<RatchetAction>, RatchetSessionError> {
        let wire = wrap_for_ratchet(
            ct,
            &link_id,
            min_crypto::LINK_DIR_INITIATOR,
            F_MLS_APP_MESSAGE,
            &link_key,
        );
        bob.reg.on_link_message(
            link_id,
            link_key,
            min_crypto::LINK_DIR_INITIATOR,
            &wire,
            Some(alice.dest),
            &bob.pid,
            lookup_for(alice),
            &mut bob.store,
        )
    }

    /// `A-S1-DRIFT-AUTHENTICATED-PATH`: a divergence on an established session
    /// stopped being silent.
    ///
    /// Before this fix NOBODY emitted `SessionDesyncDetected`: the signal from
    /// restore-LR was removed deliberately (nothing to bind it to the peer's identity), and
    /// no replacement appeared. The user saw exactly one thing — messages from
    /// the counterpart stopped arriving, without a single word why.
    #[test]
    fn three_undecryptable_messages_report_desync_with_both_epochs() {
        let (mut alice, mut bob) = (side(), side());
        let (lid, key) = ([0x11u8; 16], [0x22u8; 64]);
        run_handshake(&mut alice, &mut bob, lid, key);
        let ct = ciphertext_from_a_foreign_session();

        // The first two misses are not yet a diagnosis: a single one can be normal.
        for i in 0..(DESYNC_DECRYPT_FAILURES - 1) {
            let r = feed_as_if_from(&mut bob, &alice, lid, key, &ct);
            assert!(r.is_err(), "miss #{i} must not emit anything");
        }

        let acts = feed_as_if_from(&mut bob, &alice, lid, key, &ct)
            .expect("at the threshold a miss stops being an error and becomes a diagnosis");
        match &acts[..] {
            [RatchetAction::DesyncDetected {
                dest_hash,
                peer_credential_pk,
                own_epoch,
                peer_epoch,
            }] => {
                assert_eq!(
                    *dest_hash, alice.dest,
                    "the divergence is with this very peer"
                );
                assert!(
                    !peer_credential_pk.is_empty(),
                    "the UI addresses the reset by credential — an empty one is useless"
                );
                // Both sides right after the handshake sit on epoch 1 (MLS
                // after add_member), so here it is exactly 1/1: the divergence
                // here is not by epoch but by state within one epoch — and
                // the event must be able to say this, not just "bad".
                assert_eq!(*own_epoch, 1, "our epoch");
                assert_eq!(*peer_epoch, 1, "the sender's epoch from the public header");
            }
            other => panic!("expected exactly DesyncDetected, got {other:?}"),
        }
    }

    /// Control arm: a success zeroes the suspicion. Otherwise the counter would accumulate
    /// rare misses for months and one day raise a dialog on a healthy session.
    #[test]
    fn a_single_success_clears_the_suspicion() {
        let (mut alice, mut bob) = (side(), side());
        let (lid, key) = ([0x11u8; 16], [0x22u8; 64]);
        run_handshake(&mut alice, &mut bob, lid, key);
        let ct = ciphertext_from_a_foreign_session();

        for _ in 0..(DESYNC_DECRYPT_FAILURES - 1) {
            assert!(feed_as_if_from(&mut bob, &alice, lid, key, &ct).is_err());
        }
        exchange(
            &mut alice,
            &mut bob,
            lid,
            key,
            min_crypto::LINK_DIR_INITIATOR,
            b"alice is right here and audible",
        );
        for _ in 0..(DESYNC_DECRYPT_FAILURES - 1) {
            assert!(feed_as_if_from(&mut bob, &alice, lid, key, &ct).is_err());
        }
        // Total misses are already above the threshold — but never in a row.
    }

    /// `RELIABLE-LANE-REMOTE-SITES-REST`: one desync is one event however
    /// many undecryptable messages follow it. The event rides the reliable
    /// lane, so a peer sending a stream of them would otherwise raise one
    /// per [`DESYNC_DECRYPT_FAILURES`] frames.
    #[test]
    fn a_stream_of_undecryptable_messages_reports_desync_once() {
        let (mut alice, mut bob) = (side(), side());
        let (lid, key) = ([0x11u8; 16], [0x22u8; 64]);
        run_handshake(&mut alice, &mut bob, lid, key);
        let ct = ciphertext_from_a_foreign_session();
        let frames = DESYNC_DECRYPT_FAILURES * 10;
        let reported = (0..frames)
            .filter_map(|_| feed_as_if_from(&mut bob, &alice, lid, key, &ct).ok())
            .filter(|acts| {
                acts.iter()
                    .any(|a| matches!(a, RatchetAction::DesyncDetected { .. }))
            })
            .count();
        assert_eq!(reported, 1, "{frames} undecryptable frames");
    }

    /// Junk on the link is not a divergence. Only PARSEABLE
    /// MLS messages are counted, otherwise a broken frame would raise a dialog about
    /// resetting the session.
    #[test]
    fn garbage_never_counts_as_drift() {
        let (mut alice, mut bob) = (side(), side());
        let (lid, key) = ([0x11u8; 16], [0x22u8; 64]);
        run_handshake(&mut alice, &mut bob, lid, key);
        for _ in 0..(DESYNC_DECRYPT_FAILURES * 3) {
            assert!(feed_as_if_from(&mut bob, &alice, lid, key, &[0xABu8; 64]).is_err());
        }
        // A live session must keep working after the junk.
        exchange(
            &mut alice,
            &mut bob,
            lid,
            key,
            min_crypto::LINK_DIR_INITIATOR,
            b"session still intact",
        );
    }

    /// `RATCHET-LINK-BINDS-TO-CLAIMED-DEST`: the counterpart's address travels in
    /// BUNDLE_REQUEST in plain text and is signed by nothing, so a third
    /// node that raised ITS OWN classic Link (in Reticulum it is not
    /// authenticated) can call itself Alice. The contested part was not this
    /// half, but the end-to-end one: does a spoof establish the binding so that frames
    /// of the stranger are parsed as Alice's frames.
    ///
    /// Red arm on the tree BEFORE the fix: a third `feed` over Mallory's link
    /// returned `Ok([DesyncDetected { dest_hash: alice.dest, .. }])` —
    /// a false MITM alarm about an **innocent** counterpart, exactly the one that
    /// pushes the user to tear down a working session.
    #[test]
    fn a_spoofed_bundle_request_does_not_let_a_stranger_speak_as_alice() {
        let (mut alice, mut bob) = (side(), side());
        let (lid, key) = ([0x11u8; 16], [0x22u8; 64]);
        run_handshake(&mut alice, &mut bob, lid, key);

        // Mallory: her own Link, her own honest PQXDH bundle — and Alice's address in
        // the frame body.
        let mut mallory = side();
        let (mlid, mkey) = ([0x99u8; 16], [0xAAu8; 64]);
        mallory
            .reg
            .start_initiator(bob.dest, &mallory.pid)
            .expect("start");
        let acts = mallory
            .reg
            .on_link_established_as_initiator(bob.dest, mlid)
            .expect("lp");
        let RatchetAction::SendOnLink { plain: bundle, .. } = &acts[0] else {
            panic!("expected BUNDLE_REQUEST")
        };
        let mut spoofed = bundle.clone();
        spoofed[1..1 + INITIATOR_DEST_HASH_LEN].copy_from_slice(&alice.dest);
        let wire = wrap_for_ratchet(
            &spoofed,
            &mlid,
            min_crypto::LINK_DIR_INITIATOR,
            F_MLS_HANDSHAKE,
            &mkey,
        );
        // `BUNDLE-REQUEST-PEER-DEST-UNBOUND`: Mallory's Link proved Mallory,
        // so a bundle naming Alice is refused before any slot is touched.
        let refused = bob.reg.on_link_message(
            mlid,
            mkey,
            min_crypto::LINK_DIR_INITIATOR,
            &wire,
            Some(mallory.dest),
            &bob.pid,
            lookup_for(&alice),
            &mut bob.store,
        );
        assert!(refused.is_err(), "bundle naming Alice over Mallory's Link");

        // Verdict: frames over Mallory's link do not get into Alice's session,
        // however many there are — the DESYNC_DECRYPT_FAILURES threshold is crossed
        // twice.
        let ct = ciphertext_from_a_foreign_session();
        for i in 0..(DESYNC_DECRYPT_FAILURES * 2) {
            let r = feed_as_if_from(&mut bob, &alice, mlid, mkey, &ct);
            assert!(
                r.is_err(),
                "frame #{i} from a foreign link was parsed as Alice's frame: {:?}",
                r.ok()
            );
        }

        // Control half: the real session was not harmed by the fix.
        exchange(
            &mut alice,
            &mut bob,
            lid,
            key,
            min_crypto::LINK_DIR_INITIATOR,
            b"alice is still audible",
        );
    }

    /// `BUNDLE-REQUEST-PEER-DEST-UNBOUND`: a Link peer naming Alice in its
    /// BUNDLE_REQUEST used to replace the PendingResponder of Alice's own
    /// handshake, and Alice's WELCOME then failed on Bob. The Link's proven
    /// peer is Mallory, so the claim is refused and Alice's handshake ends.
    #[test]
    fn a_link_peer_cannot_replace_anothers_pending_handshake() {
        let (mut alice, mut bob, mut mallory) = (side(), side(), side());
        let (lid, key) = ([0x11u8; 16], [0x22u8; 64]);
        let (mlid, mkey) = ([0x99u8; 16], [0xAAu8; 64]);
        let bundle_of = |s: &mut Side, link: [u8; 16], to: [u8; ADDRESS_LEN]| {
            s.reg.start_initiator(to, &s.pid).expect("start");
            let acts = s
                .reg
                .on_link_established_as_initiator(to, link)
                .expect("lp");
            let RatchetAction::SendOnLink { plain, .. } = &acts[0] else {
                panic!("expected BUNDLE_REQUEST")
            };
            plain.clone()
        };
        let hs = |plain: &[u8], link: &[u8; 16], dir: u8, k: &[u8; 64]| {
            wrap_for_ratchet(plain, link, dir, F_MLS_HANDSHAKE, k)
        };

        let bundle = bundle_of(&mut alice, lid, bob.dest);
        let racts = bob
            .reg
            .on_link_message(
                lid,
                key,
                min_crypto::LINK_DIR_INITIATOR,
                &hs(&bundle, &lid, min_crypto::LINK_DIR_INITIATOR, &key),
                Some(alice.dest),
                &bob.pid,
                lookup_for(&alice),
                &mut bob.store,
            )
            .expect("bob takes Alice's bundle");
        let RatchetAction::SendOnLink {
            plain: response, ..
        } = &racts[0]
        else {
            panic!("expected RESPONSE")
        };

        // Mallory, on her own Link, names Alice while Alice's handshake is
        // still pending on Bob.
        let mut spoofed = bundle_of(&mut mallory, mlid, bob.dest);
        spoofed[1..1 + INITIATOR_DEST_HASH_LEN].copy_from_slice(&alice.dest);
        let _ = bob.reg.on_link_message(
            mlid,
            mkey,
            min_crypto::LINK_DIR_INITIATOR,
            &hs(&spoofed, &mlid, min_crypto::LINK_DIR_INITIATOR, &mkey),
            Some(mallory.dest),
            &bob.pid,
            lookup_for(&alice),
            &mut bob.store,
        );

        let iacts = alice
            .reg
            .on_link_message(
                lid,
                key,
                min_crypto::LINK_DIR_RESPONDER,
                &hs(response, &lid, min_crypto::LINK_DIR_RESPONDER, &key),
                Some(bob.dest),
                &alice.pid,
                lookup_for(&bob),
                &mut alice.store,
            )
            .expect("alice takes the response");
        let RatchetAction::SendOnLink { plain: welcome, .. } = &iacts[0] else {
            panic!("expected WELCOME")
        };
        let wacts = bob
            .reg
            .on_link_message(
                lid,
                key,
                min_crypto::LINK_DIR_INITIATOR,
                &hs(welcome, &lid, min_crypto::LINK_DIR_INITIATOR, &key),
                Some(alice.dest),
                &bob.pid,
                lookup_for(&alice),
                &mut bob.store,
            )
            .expect("Alice's WELCOME lands on her own pending handshake");
        assert!(matches!(
            wacts[0],
            RatchetAction::Established {
                role: LinkRole::Responder,
                ..
            }
        ));
    }

    /// One app message sender→receiver; the receiver's result is returned
    /// as is (TASK-261: it can fail on a locked store).
    fn try_exchange(
        sender: &mut Side,
        receiver: &mut Side,
        link_id: [u8; 16],
        link_key: [u8; 64],
        msg: &[u8],
    ) -> Result<Vec<RatchetAction>, RatchetSessionError> {
        let RatchetAction::SendOnLink { plain: ct, .. } = sender
            .reg
            .encrypt_app(&receiver.dest, msg, &mut sender.store)
            .expect("encrypt")
        else {
            panic!()
        };
        let dir = min_crypto::LINK_DIR_INITIATOR;
        let wire = wrap_for_ratchet(&ct, &link_id, dir, F_MLS_APP_MESSAGE, &link_key);
        receiver.reg.on_link_message(
            link_id,
            link_key,
            dir,
            &wire,
            Some(sender.dest),
            &receiver.pid,
            lookup_for(sender),
            &mut receiver.store,
        )
    }

    fn opened(acts: &Result<Vec<RatchetAction>, RatchetSessionError>, msg: &[u8]) -> bool {
        matches!(acts.as_deref(), Ok([RatchetAction::DecryptedApp { plaintext, .. }]) if plaintext == msg)
    }

    /// TASK-177: `sender`'s MLS ciphertext of `msg` to `receiver`.
    fn app_ct(sender: &mut Side, receiver: &Side, msg: &[u8]) -> Vec<u8> {
        let RatchetAction::SendOnLink { plain, .. } = sender
            .reg
            .encrypt_app(&receiver.dest, msg, &mut sender.store)
            .expect("encrypt")
        else {
            panic!("encrypt_app gives SendOnLink")
        };
        plain
    }

    /// TASK-177: `side`'s session with `peer`, as the disk would hold it.
    fn session_snapshot(side: &Side, peer: &[u8; ADDRESS_LEN]) -> Vec<u8> {
        let Some(Entry::Established { session, .. }) = side.reg.entries.get(peer) else {
            panic!("established")
        };
        session.snapshot().expect("snapshot")
    }

    /// TASK-177: put `side`'s session with `peer` back to `snapshot`, as a
    /// restored old copy of the store would.
    fn roll_back(side: &mut Side, peer: &[u8; ADDRESS_LEN], snapshot: &[u8]) {
        let Some(Entry::Established { session, .. }) = side.reg.entries.get_mut(peer) else {
            panic!("established")
        };
        *session = Session::from_snapshot(snapshot).expect("from snapshot");
    }

    /// TASK-177: a copy of a message Bob opened (a retransmit after a lost
    /// ACK) is refused as before, and the session stays.
    #[test]
    fn a_copy_of_an_opened_message_is_no_rollback() {
        let (mut alice, mut bob) = (side(), side());
        let (lid, key) = ([0x11u8; 16], [0x22u8; 64]);
        run_handshake(&mut alice, &mut bob, lid, key);
        let ct = app_ct(&mut alice, &bob, b"once");
        assert!(opened(
            &feed_as_if_from(&mut bob, &alice, lid, key, &ct),
            b"once"
        ));
        for _ in 0..DESYNC_DECRYPT_FAILURES {
            assert!(
                feed_as_if_from(&mut bob, &alice, lid, key, &ct).is_err(),
                "a copy is refused and reports nothing"
            );
        }
        assert!(bob.reg.is_established(&alice.dest));
    }

    /// TASK-314: a message whose session state the store refused is a
    /// store error, apart from a message that does not open: the node
    /// withholds the Resource proof on it, so the sender retries.
    #[test]
    fn a_refused_state_save_is_a_store_error() {
        let (mut alice, mut bob) = (side(), side());
        let (lid, key) = ([0x11u8; 16], [0x22u8; 64]);
        run_handshake(&mut alice, &mut bob, lid, key);
        let (refusing, path) = crate::handlers::read_only_store("task314-session");
        bob.store = refusing;
        let ct = app_ct(&mut alice, &bob, b"unsaved");

        let got = feed_as_if_from(&mut bob, &alice, lid, key, &ct);
        let _ = std::fs::remove_file(&path);
        assert!(
            matches!(got, Err(RatchetSessionError::Store(_))),
            "a refused save is a store error: {got:?}"
        );
    }

    /// TASK-177: Alice's session is rolled back two messages; her next one
    /// reuses a spent message key. Bob drops the session at once rather
    /// than after `DESYNC_DECRYPT_FAILURES`, and his new handshake rotates
    /// Alice onto fresh keys both ways.
    #[test]
    fn a_rolled_back_peer_is_dropped_and_a_new_session_heals() {
        let (mut alice, mut bob) = (side(), side());
        let (link1, key1) = ([0x11u8; 16], [0x22u8; 64]);
        run_handshake(&mut alice, &mut bob, link1, key1);
        let before = session_snapshot(&alice, &bob.dest);
        for msg in [&b"one"[..], b"two"] {
            let ct = app_ct(&mut alice, &bob, msg);
            assert!(opened(
                &feed_as_if_from(&mut bob, &alice, link1, key1, &ct),
                msg
            ));
        }
        roll_back(&mut alice, &bob.dest, &before);
        let ct = app_ct(&mut alice, &bob, b"after the rollback");
        let acts = feed_as_if_from(&mut bob, &alice, link1, key1, &ct);
        assert!(
            matches!(acts.as_deref(), Ok([RatchetAction::StaleSender { dest_hash }]) if *dest_hash == alice.dest),
            "a new message under a spent generation is a stale sender: {acts:?}"
        );
        assert!(!bob.reg.is_established(&alice.dest), "dropped at once");

        let (link2, key2) = ([0x33u8; 16], [0x44u8; 64]);
        run_handshake(&mut bob, &mut alice, link2, key2);
        exchange(
            &mut bob,
            &mut alice,
            link2,
            key2,
            min_crypto::LINK_DIR_INITIATOR,
            b"fresh from bob",
        );
        exchange(
            &mut alice,
            &mut bob,
            link2,
            key2,
            min_crypto::LINK_DIR_RESPONDER,
            b"fresh from alice",
        );
    }

    /// TASK-261, the field run of TASK-246: Bob's app restarted, so his
    /// store holds the row of an earlier session with Alice (version 1)
    /// and his registry is empty. Alice handshakes again while Bob's store
    /// is locked, then sends one message while locked and one after the
    /// unlock. Every step must succeed, and the state Bob reached while
    /// locked must reach the disk.
    #[test]
    fn handshake_while_locked_survives_unlock() {
        const DEK: [u8; 32] = [0x61; 32];
        let mut alice = side();
        let mut bob = side();
        bob.store.unlock(DEK);
        let (link1, key1) = ([0x11; 16], [0x22; 64]);
        run_handshake(&mut alice, &mut bob, link1, key1);
        exchange(
            &mut alice,
            &mut bob,
            link1,
            key1,
            min_crypto::LINK_DIR_INITIATOR,
            b"before",
        );
        let prior = bob.store.mls_state_load(&alice.dest).unwrap().unwrap();

        // Both apps restart: registries are empty, Bob's row stays.
        alice.reg = RatchetRegistry::new(alice.dest);
        bob.reg = RatchetRegistry::new(bob.dest);
        bob.store.lock();

        let (link2, key2) = ([0x33; 16], [0x44; 64]);
        let welcome = run_handshake_to_welcome(&mut alice, &mut bob, link2, key2);
        let locked = try_exchange(&mut alice, &mut bob, link2, key2, b"locked");
        // Sending keeps save-before-send: no ciphertext leaves while locked.
        assert!(bob
            .reg
            .encrypt_app(&alice.dest, b"x", &mut bob.store)
            .is_err());
        bob.store.unlock(DEK);
        let saved = bob.reg.persist_unsaved(&mut bob.store);
        let row = bob.store.mls_state_load(&alice.dest).unwrap().unwrap();
        let after = try_exchange(&mut alice, &mut bob, link2, key2, b"after");

        let welcome_ok = matches!(
            welcome.as_deref(),
            Ok([RatchetAction::Established {
                role: LinkRole::Responder,
                ..
            }])
        );
        assert!(
            welcome_ok && opened(&locked, b"locked") && opened(&after, b"after"),
            "welcome {welcome:?}\nlocked {locked:?}\nafter {after:?}"
        );
        assert_eq!(
            saved, 1,
            "the session Bob reached while locked is written at unlock"
        );
        assert!(
            row.version > prior.version,
            "the disk moved past the earlier session"
        );
    }
}
