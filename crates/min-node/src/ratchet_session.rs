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
//! - **N>2.** The group wire lives in [`crate::group::session`]; here it is exactly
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
    /// restore-LR, which is why it was removed (see `link::restore`).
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
        // the session's link::state::LinkRole). Anti-reflection: our packet reflected back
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
    /// the `LinkRegistry` (`link::state::LinkSession::derived_key`,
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
mod tests;
