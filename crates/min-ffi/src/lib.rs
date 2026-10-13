// SPDX-License-Identifier: Apache-2.0
//! `min-ffi` — UniFFI bindings for `min-node`.
//!
//! Phase 1: identity API (sync).
//! Phase 2: async lifecycle (`start_listen` + `stop` + `recv_event`).
//!
//! ## `config_dir` contract
//!
//! `config_dir` — an **already app-scoped** path, passed in by the caller:
//! - Android: `Context.filesDir.absolutePath` (= `/data/data/<pkg>/files/`).
//! - CLI/desktop: for example `~/.config/min`.
//!
//! `min-ffi` does NOT add a `min/` suffix itself. File layout:
//! `<config_dir>/<name>.identity` for the private key,
//! `<config_dir>/<name>/messages.db` for the SQLite store.
//!
//! ## Runtime
//!
//! The Tokio Runtime is created in the sync `new()` and kept in an `Option`. On `Drop`,
//! `shutdown_background()` is used — without it, dropping NodeApi from a tokio
//! context (for example, from a Kotlin coroutine) panics with
//! `Cannot drop a runtime in a context where blocking is not allowed`.

#![warn(missing_docs)]

use min_identity::ADDRESS_LEN;
use std::path::PathBuf;
use std::sync::Arc;

/// WIDTH-DRIFT S2: width of the protocol address in bytes — the only export
/// of this number across the FFI boundary.
///
/// `identity_hash` / `destination_hash` / `transport_id` / BLE `peer_id` have
/// exactly this width; the hex representation is twice as long. Kotlin must take
/// the value from here instead of keeping its own literal: before WIDTH-DRIFT, five Kotlin-
/// sites were stuck at 16 bytes after the address was widened to 24 (`A1b`), and
/// there was no way to notice this: the compiler does not look across the boundary.
///
/// Single source: [`min_identity::ADDRESS_LEN`].
#[uniffi::export]
pub fn address_len() -> u32 {
    ADDRESS_LEN as u32
}

use min_crypto::{at_rest, backup, recovery};
use min_identity::storage::{save_identity, StorageError};
use min_identity::{mnemonic, Destination, PrivateIdentity, PublicIdentity};
use min_node::events::{
    LinkRole as CoreLinkRole, NodeCommand as CoreCommand, NodeEvent as CoreEvent,
    SendStatus as CoreSendStatus,
};
use min_node::pathfinder::resolve_via_path_request_with_retries;
use min_node::propagation::peer::{DELIVERY_ASPECT, LXMF_APP_NAME as LXMF_APP, PROPAGATION_ASPECT};
use min_node::{node_loop, EventSink, Metrics, NodeContext};
use min_packet::ProofKind as CoreProofKind;
use min_store::roster::{RosterPolicy, RosterRole, RosterRow};
use min_store::roster_invite;
use min_transport::{
    start_ble_transport, BleInbound, BleRadioPort, ClientObfs, Iface, MultiTransport,
    TcpAnnounceClient, TransportAddr, MAX_BLE_MTU, MIN_BLE_MTU,
};
use sha2::{Digest, Sha256};
use tokio::runtime::Runtime;
use tokio::sync::{mpsc, Mutex};
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;
use zeroize::Zeroizing;

uniffi::setup_scaffolding!();

mod api_device;
mod api_groups;
mod api_history;
mod api_identity;
mod api_lifecycle;
mod api_messaging;
mod api_roster;
mod backup_bundle;
mod ble_auth;
mod channels;
mod event_convert;
mod events;
mod history;
mod identity_files;
mod pending_drain;
mod tcp_peer;
mod tls;
use backup_bundle::*;
pub use backup_bundle::{backup_export, backup_import_apply, backup_import_parse, BackupContent};
use ble_auth::*;
pub use ble_auth::{
    ble_ephemeral_sign, identity_verify_ble_auth, BleEphemeralSignature, BleIdentityBinding,
};
pub use channels::{ChannelCursorEntry, HostedChannelInfo, PulledChannelPost};
use event_convert::*;
pub use events::{
    Attachment, BleOutboundChunk, ChannelPostInfo, DiscoveredChannelInfo, FfiProofKind,
    FfiRosterPolicy, FfiRosterRole, GroupMemberRole, LinkRole, NodeEvent, ReactionSide,
    RosterCreatedInfo, RosterInfo, RosterMemberInfo, RosterPostOutcome, SendStatus,
};
use history::*;
pub use history::{
    AttachmentBlob, GroupHistoryItem, HistoryItem, MsgStatus, SearchCursor, SearchHit, SearchPage,
    SearchScanPosition,
};
use identity_files::*;
use pending_drain::*;
use tcp_peer::*;
pub use tcp_peer::{probe_node, EndpointHint, TcpPeer};
pub use tls::{install_platform_tls, PlatformTlsConnector, PlatformTlsEngine, TlsEngineError};

const IDENTITY_EXT: &str = "identity";
/// IDEXPORT base-2: sealed-entropy file (separate at-rest domain) alongside
/// the identity file — lets the backup mnemonic be shown again.
const SEED_EXT: &str = "seed";
/// SEC-13: per-install salt file `.identity_salt` in `config_dir`.
/// Identity file names are `hex(sha256(salt||name)[..8]).identity` — `ls`
/// of the directory does not reveal the human-readable name. The salt is not a secret (it only
/// guards against a rainbow table without install-time access); it lives next to the identity and
/// is created atomically on first access. Pre-existing `{name}.identity` /
/// `{name}.seed` are migrated on the first load (rename → new hash name).
const IDENTITY_NAME_SALT_FILE: &str = ".identity_salt";
const IDENTITY_NAME_SALT_LEN: usize = 16;
const IDENTITY_NAME_HASH_BYTES: usize = 8;
const MNEMONIC_AT_REST_DOMAIN: &[u8] = b"min-identity-mnemonic-at-rest-v1";
/// SEC-1 HKDF domain separation for the identity-key envelope. Tier-2
/// messages.db uses a different string → the same device-DEK stays isolated.
const ID_AT_REST_DOMAIN: &[u8] = b"min-identity-at-rest-v1";
/// Places bound into the at-rest AAD, so the identity key and the mnemonic
/// entropy cannot stand in for each other even under one domain mix-up.
const ID_AT_REST_PLACE: &[u8] = b"identity.private";
const MNEMONIC_AT_REST_PLACE: &[u8] = b"identity.entropy";
const LXMF_ASPECTS: &[&str] = &[DELIVERY_ASPECT];
/// Event channel. When the buffer is full, `try_send` drops the event and logs a warning.
const EVENTS_BUFFER: usize = 256;
/// FFI → node_loop command channel. `send_lxmf` uses `try_send` —
/// on overflow it returns `FfiError::Transport`; the caller must retry.
const COMMANDS_BUFFER: usize = 64;

/// NET-RENDEZVOUS item 3: per-attempt timeout for the `expect_id_hex` probe
/// in [`NodeApi::start_combined`]. Shorter than min-cli's `--id-timeout`
/// default (15s, `min-cli/src/main.rs`): that default covers path resolution
/// over a multi-hop relay mesh, while this leg dials the node the link named
/// directly (one hop), so a real path-response is expected within
/// milliseconds — 5s comfortably covers mobile-network jitter. Not exposed
/// to Kotlin: nothing in the UI needs to tune it. The part-A bind that
/// follows (TASK-207) gets its own window of the same length.
const NODE_ID_VERIFY_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);

/// Error returned by every fallible `NodeApi` call. The message carries a
/// human-readable cause for logs; branch on the variant, not on the text.
#[derive(Debug, thiserror::Error, uniffi::Error)]
#[uniffi(flat_error)]
pub enum FfiError {
    /// An identity key could not be read, unsealed or used: wrong or missing
    /// device key for a sealed file, a corrupt key file, or a key that cannot
    /// form an address.
    #[error("identity error: {0}")]
    Identity(String),
    /// The target already exists: an identity name, its directory, or a
    /// file the call would have to overwrite. The message names it.
    #[error("already exists: {0}")]
    AlreadyExists(String),
    /// The named identity, roster, channel or record does not exist on this
    /// device. The message names what was looked up.
    #[error("not found: {0}")]
    NotFound(String),
    /// A file-system operation failed, or a background task running the
    /// call could not be joined.
    #[error("io error: {0}")]
    Io(String),
    /// An argument was rejected before any work was done: bad hex, wrong
    /// length, malformed card or backup, wrong recovery password.
    #[error("invalid argument: {0}")]
    InvalidArgument(String),
    /// The network side failed: an interface could not start, the node loop
    /// stopped, or a command queue was full. A full queue is transient;
    /// retry the call.
    #[error("transport error: {0}")]
    Transport(String),
    /// The local message database failed to read or write.
    #[error("store error: {0}")]
    Store(String),
    /// The call needs a started node; call one of the `start_*` methods first.
    #[error("node is not running")]
    NotRunning,
    /// A `start_*` method was called while the node is already running;
    /// call `stop` first.
    #[error("node is already running")]
    AlreadyRunning,
    /// The pathfinder exhausted its attempts — no path to the destination was resolved.
    /// This error is **not returned** from `send_lxmf` (it returns a queued result),
    /// but is used as the reason marker in `SendStatus::Failed`.
    /// Documented for the Kotlin side: matching `reason == "NoPath"`
    /// or `status_kind == Failed && reason.startsWith("NoPath")`.
    #[error("no path to destination")]
    NoPath,
    /// SEC-9 `FFI-DEK-NONE-CONFLATES-LOCKED-AND-ABSENT`: `lock_dek()`
    /// erased the device-DEK, but the operation requires sealed access to `messages.db`.
    /// It differs from "no DEK set at all" (legacy plaintext), where the call
    /// goes through. The Kotlin side treats this as "re-unlock needed".
    #[error("device DEK is locked")]
    DekLocked,
    /// `ONBOARD-1`: the intro card's pre-key is past its grace window, so the
    /// peer has already wiped that seed and nothing sealed to it would open.
    /// Kept apart from `InvalidArgument` so the UI can ask for a fresh card
    /// instead of calling this one broken.
    #[error("intro card expired: {0}")]
    IntroCardExpired(String),
}

/// `ONBOARD-1`: an expired pre-key gets its own variant, and a failed local
/// write is `Store` (TASK-190: the card was fine, this phone could not keep
/// it). Every other rejection is about the card and stays `InvalidArgument`.
fn intro_card_error_to_ffi(err: min_node::pq_bundle_session::IntroCardError) -> FfiError {
    use min_node::pq_bundle_session::IntroCardError as E;
    match err {
        E::Expired { .. } => FfiError::IntroCardExpired(err.to_string()),
        E::Store(_) => FfiError::Store(err.to_string()),
        other => FfiError::InvalidArgument(other.to_string()),
    }
}

impl From<StorageError> for FfiError {
    fn from(err: StorageError) -> Self {
        match err {
            StorageError::Exists(path) => FfiError::AlreadyExists(path),
            StorageError::InvalidSize { .. } => FfiError::Identity(err.to_string()),
            StorageError::Io(e) => FfiError::Io(e.to_string()),
        }
    }
}

impl From<at_rest::AtRestError> for FfiError {
    fn from(err: at_rest::AtRestError) -> Self {
        // Wrong DEK/domain/corruption/version — the key's integrity is broken.
        FfiError::Identity(err.to_string())
    }
}

impl From<recovery::RecoveryError> for FfiError {
    fn from(err: recovery::RecoveryError) -> Self {
        use recovery::RecoveryError as R;
        match err {
            // Wrong password / corruption — the only "normal" failure of the
            // re-auth. The Kotlin side treats ANY err from `recovery_unwrap_
            // dek` as "wrong password" (gate + throttle, S4).
            R::WrongPassword => FfiError::InvalidArgument("wrong recovery password".into()),
            R::NotRecovery | R::UnsupportedVersion(_) | R::WeakPassword => {
                FfiError::InvalidArgument(err.to_string())
            }
            R::Kdf(m) => FfiError::Identity(format!("argon2: {m}")),
        }
    }
}

/// IDEXPORT #1 — seal the device-DEK under the recovery password (S4 logout flow:
/// the Kotlin side holds the raw DEK from Keystore → blob in `min_prefs`). A free
/// FFI function (pure crypto, no `NodeApi` state).
#[uniffi::export]
pub fn recovery_wrap_dek(dek: Vec<u8>, password: String) -> Result<Vec<u8>, FfiError> {
    // SEC-4-cleanup #2: zero the input DEK buffer on drop (the Vec heap would
    // otherwise outlive the scope; security-critical for plaintext DEK at the FFI boundary).
    let dek = Zeroizing::new(dek);
    let key = <[u8; 32]>::try_from(dek.as_slice())
        .map_err(|_| FfiError::InvalidArgument("DEK must be exactly 32 bytes".into()))?;
    let key = Zeroizing::new(key);
    recovery::wrap(&key, &password).map_err(FfiError::from)
}

/// IDEXPORT #1 — unseal the recovery blob with the password → DEK (S4 re-auth:
/// the Kotlin side then re-wraps the DEK under Keystore, critical invariant B2).
/// Any error means "wrong password" for the gate.
#[uniffi::export]
pub fn recovery_unwrap_dek(blob: Vec<u8>, password: String) -> Result<Vec<u8>, FfiError> {
    recovery::unwrap(&blob, &password)
        .map(|k| k.to_vec())
        .map_err(FfiError::from)
}

// ──────────────────────────────────────────────────────────────────────
// IDEXPORT #3 — encrypted AND-gate backup (passphrase AND mnemonic)
// ──────────────────────────────────────────────────────────────────────

impl From<backup::BackupError> for FfiError {
    fn from(err: backup::BackupError) -> Self {
        use backup::BackupError as B;
        match err {
            // AND-gate: the blob does not know which of the two is wrong (one
            // arm, one HMAC), so the UI must say "password OR words".
            B::WrongSecrets => {
                FfiError::InvalidArgument("wrong backup passphrase or mnemonic".into())
            }
            B::NotBackup | B::UnsupportedVersion(_) | B::Corrupt => {
                FfiError::InvalidArgument(err.to_string())
            }
            B::Kdf(m) => FfiError::Identity(format!("argon2: {m}")),
        }
    }
}

/// TASK-177: what [`NodeApi::forget_rolled_back_states`] found.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct RolledBackStates {
    /// 1:1 sessions dropped.
    pub pair_sessions: u32,
    /// Group states kept and only counted.
    pub groups: u32,
}

/// TASK-270 NEW-8: an identity name is a directory name; past this many bytes
/// the file system refuses it anyway (NAME_MAX is 255), and well before that
/// the name stops being a name. Below `BACKUP_NAME_MAX`, so every name an
/// identity can carry fits a backup.
pub const MAX_IDENTITY_NAME_BYTES: usize = 128;
const _: () = assert!(MAX_IDENTITY_NAME_BYTES <= BACKUP_NAME_MAX);

/// A local identity as returned by `identity_create` and `identity_load`.
#[derive(Clone, uniffi::Record)]
pub struct IdentityInfo {
    /// The identity's name on this device; also its directory name under
    /// `config_dir`.
    pub name: String,
    /// Hash of the public identity, lowercase hex (48 characters).
    pub identity_hash_hex: String,
    /// The LXMF delivery address peers send messages to, lowercase hex.
    pub destination_hash_hex: String,
    /// The 64-byte core public key (X25519 ‖ Ed25519), lowercase hex.
    pub public_key_hex: String,
    /// S8c dest_hash binding: 2016B hybrid identity (64B core ‖ 1952B ML-DSA-65
    /// pub) in hex (4032 characters). Needed where a side must reconstruct a
    /// BOUND identity whose `hash()` == the address: roster member-identity,
    /// path-table seed. `public_key_hex` (64B core) remains for BLE-auth/Link (Ed25519/
    /// X25519 contexts; the address is not derived from them).
    pub hybrid_identity_hex: String,
    /// IDEXPORT base-2: 12-word backup mnemonic. `Some` ONLY on
    /// `identity_create` (model A) — the UI must show it immediately (M4).
    /// `None` on `identity_load` (again — via `identity_mnemonic`).
    pub mnemonic: Option<String>,
}

/// TASK-302: the mnemonic is the whole identity; `Debug` says only whether
/// it is there.
impl std::fmt::Debug for IdentityInfo {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("IdentityInfo")
            .field("name", &self.name)
            .field("identity_hash_hex", &self.identity_hash_hex)
            .field("destination_hash_hex", &self.destination_hash_hex)
            .field("public_key_hex", &self.public_key_hex)
            .field("hybrid_identity_hex", &self.hybrid_identity_hex)
            .field("mnemonic", &self.mnemonic.as_ref().map(|_| "<redacted>"))
            .finish()
    }
}

/// SEC-BLE: public keys of the identity, separately. The Kotlin side needs them in
/// `BleRadioManager` for the challenge/response handshake. The check is
/// **two-way since 2026-09-01** (`SEC-BLE-SYMMETRIC-AUTH` closed): the central
/// challenges the peripheral, the peripheral challenges the central with its own nonce and
/// does not set `Authed` until the central proves the id it claims. Until that date this doc
/// said "one-way", and that was correct — the word "mutual" came back into the
/// text not out of carelessness but because the mechanism now exists.
/// `ed25519_pub` goes into the AUTH_RESPONSE payload (peripheral), and the receiver
/// (central) recomputes `SHA256(x25519_pub || ed25519_pub)[:16]` to compare it with the
/// identity hash announced in the Identity characteristic. Without X25519 the
/// identity-substitution attack cannot be closed.
#[derive(Debug, Clone, uniffi::Record)]
pub struct IdentityPublicKeys {
    /// 32 bytes of raw Ed25519 verifying key (`PublicIdentity::sign_pub_bytes`).
    pub ed25519_pub: Vec<u8>,
    /// 32 bytes of raw X25519 public key (`PublicIdentity::encryption_pub_bytes`).
    pub x25519_pub: Vec<u8>,
}

/// ONBOARD-1-NFC: what the accepted intro card yielded. By this point the peer already sits in
/// `known_destinations` — verified, and with an offline pre-key.
#[derive(Debug, Clone, uniffi::Record)]
pub struct IntroCardPeer {
    /// LXMF address of the peer: 48 hex characters (24 bytes, `ADDRESS_LEN`).
    /// The card does not "report" it but PROVES it — the keys in it are recomputed
    /// into this address, otherwise the receipt is rejected.
    pub dest_hash_hex: String,
    /// Unverified UI label from the card (may be empty) — exactly the same kind as
    /// the `name=` in a contact QR. The address is not confirmed by the name.
    pub display_name: String,
}

/// `ONBOARD-PQ-BOUND-NOT-IN-UI`: whether the peer's post-quantum key has been received.
///
/// **There are three outcomes, not two, and this is part of the contract** — the same argument
/// [`BleIdentityBinding`]. A boolean answer would collapse "the key not fetched yet" and
/// "we know nothing about this peer" into one `false`, while for a human these are
/// different screens and different actions: in the first case wait, in the second —
/// get acquainted again.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum PqBinding {
    /// The peer's hybrid key was received: the address is committed by the PQ part.
    Bound,
    /// The path is known, the record is core-only — the PQ bundle is NOT fetched yet (A3/A4).
    /// Not "a peer without PQ" but "not yet": the state is temporary and resolves itself.
    CoreOnly,
    /// There is no record of the peer at all. It differs from [`Self::CoreOnly`] in that
    /// there is nothing to wait for — no announce from it has reached us.
    Unknown,
}

/// Mirror of [`min_node::GroupCopy`]: the state of one member's copy of
/// a group message.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum GroupCopy {
    /// Sent to the member directly; waiting for the delivery proof.
    Sent,
    /// The member's PQ bundle is not known yet; the copy waits for it.
    WaitingForBundle,
    /// No proof came; the copy is sealed for the member and stored on
    /// the propagation node.
    OnNode,
    /// The member proved delivery.
    Proven,
    /// The copy could not be sent or parked.
    Lost,
}

impl From<min_node::GroupCopy> for GroupCopy {
    fn from(copy: min_node::GroupCopy) -> Self {
        match copy {
            min_node::GroupCopy::Sent => Self::Sent,
            min_node::GroupCopy::WaitingForBundle => Self::WaitingForBundle,
            min_node::GroupCopy::OnNode => Self::OnNode,
            min_node::GroupCopy::Proven => Self::Proven,
            min_node::GroupCopy::Lost => Self::Lost,
        }
    }
}

/// `PROP-ACK-MVP`: `convert_core_event` — acceptance of the FFI conversion directly, without
/// node_loop (the function is not `pub`, so the test lives inside the crate, like
/// `logcat_filter_tests` above, not in `tests/*` — an integration test cannot see a
/// private function, and making it public just for the test would be a wider diff
/// than needed).
#[cfg(test)]
mod convert_core_event_propagation_node_tests;

/// State of one active node_loop run. Stored in a `Mutex<Option<...>>`
/// inside `NodeApi`: `None` = NotRunning, `Some(...)` = AlreadyRunning.
///
/// `PANIC-IN-BACKGROUND-TASK-IS-SILENT`: the earlier revision also held here two more
/// "keep-alive" senders (`events_tx`/`receipts_tx`), whose sole purpose was to keep
/// the mpsc channels from closing before `stop()`. The effect was a side effect and harmful:
/// side-effecting and harmful: `node_loop` is the only holder of ANOTHER clone of those
/// same senders (`ctx.events_tx`, see `finalize_start`), and it drops its own
/// clone on ANY task end (`cancel()`, an error, a panic — unwinding
/// drops the stack, including `ctx`). The second clone in `RunState` survived this and
/// kept the channel open until an explicit `stop()`, so `recv_event` did not
/// get `None` and raised no error while a panicked `node_loop` went unnoticed
/// until the caller checked by hand. Verified: `EventSink` inside `node_loop`
/// is never cloned (`grep -n "events_tx.clone\|EventSink::new"`
/// in `crates/min-node/src/node.rs` — 0 matches), so the extra clone did not
/// protect against premature closing in any legitimate scenario —
/// it only masked an unrequested one. `join` is the only way to tell
/// "the channel closed because `stop()` was called" from "`node_loop` died itself":
/// see `NodeApi::event_channel_closed`.
struct RunState {
    cancel: CancellationToken,
    join: JoinHandle<Result<(), std::convert::Infallible>>,
    /// Command channel → `node_loop`. `send_lxmf` pushes `NodeCommand::SendLxmf`
    /// via `try_send`.
    commands_tx: mpsc::Sender<CoreCommand>,
}

/// SEC-9 state of the device-DEK. Not an FFI type (internal): outwardly the difference
/// is visible as `Ok`/[`FfiError::DekLocked`].
///
/// `FFI-DEK-NONE-CONFLATES-LOCKED-AND-ABSENT`: `Option<Zeroizing<[u8;32]>>`
/// did not tell apart two different `None`s — "DEK was never set" (legacy
/// plaintext at-rest, a legitimate mode) and "DEK erased by `lock_dek()`". Both went
/// into `Store::open(path, None)`, that is into passthrough, and the locked
/// app wrote names/bodies to SQLite as plaintext.
enum DekState {
    /// `NodeApi::new(_, None)` — legacy plaintext at-rest.
    Absent,
    /// Key in RAM.
    Unlocked(Zeroizing<[u8; 32]>),
    /// `lock_dek()` fired; until `unlock_dek()` sealed access is closed.
    Locked,
}

/// The app's handle to one Min node: identities, lifecycle, messaging,
/// groups, channels and history. Create one per process with
/// [`NodeApi::new`].
#[derive(uniffi::Object)]
pub struct NodeApi {
    config_dir: PathBuf,
    /// SEC-1 device DEK (32B, AES-256). `Some` → identity file sealed
    /// at-rest (`min_crypto::at_rest`); `None` → legacy plaintext
    /// (backward-compat). Passed in by the caller 1× into [`NodeApi::new`]
    /// (Android: unwrapped from Keystore — Slice 3).
    ///
    /// SEC-9: wrapped in `Mutex<Option<Zeroizing<[u8;32]>>>` for session-
    /// scoped DEK-TTL: `lock_dek()` zeroes the heap copy (Zeroizing::drop
    /// erases it), `unlock_dek()` restores it. Bundle SEC-4-cleanup #2:
    /// the field was `Option<[u8;32]>` (zeroing only in `Drop`); now
    /// Zeroizing-managed between lock/unlock cycles.
    ///
    /// `FFI-DEK-NONE-CONFLATES-LOCKED-AND-ABSENT`: the type is [`DekState`], not
    /// `Option`, because `None` merged "DEK not set" and "DEK locked",
    /// and `Store::open(path, None)` opened the DB in passthrough for both.
    dek: std::sync::Mutex<DekState>,
    /// Tokio runtime for spawning node_loop. In an `Option` — for
    /// `shutdown_background()` in `Drop`.
    runtime: std::sync::Mutex<Option<Runtime>>,
    /// State of the active run. `None` = idle.
    state: Mutex<Option<RunState>>,
    /// Receiver of the event channel. **A separate mutex** from `state`, so that
    /// `stop()` does not deadlock with a hanging `recv_event` (recv holds this
    /// lock across await, stop works with `state`, the locks do not overlap).
    events_rx: Mutex<Option<mpsc::Receiver<CoreEvent>>>,
    /// PROD-FFI-DROP-PATHS #2: reliable lane (unbounded) for
    /// `SendReceipt`/`BackgroundMessageSpooled` — `recv_event` drains it
    /// with biased priority ahead of the droppable `events_rx`. It is closed together with
    /// `events_rx` on `stop()` (both sender clones in `RunState` are dropped).
    receipts_rx: Mutex<Option<mpsc::UnboundedReceiver<CoreEvent>>>,
    /// Step 6 S3: BLE inbound — the Kotlin radio pushes peer events and raw
    /// GATT chunks. The sender (Clone) is set by `start_ble` and is overwritten
    /// by the next `start_ble` (the old converter task then ends).
    ble_inbound: Mutex<Option<mpsc::Sender<BleInbound>>>,
    /// Step 6 S3: BLE outbound — single consumer (like `events_rx`,
    /// a separate mutex from `state`: `stop()` must not deadlock on a
    /// hanging `recv_ble_outbound`). The channel closes by itself when
    /// the `node_loop` task ends (handle drop → outbound_tx drop).
    ble_outbound: Mutex<Option<mpsc::Receiver<min_transport::BleOutbound>>>,
    /// PROD-OBS-CRASH Part 2: lifetime counters rx/tx/dropped/spooled. One
    /// Arc per process (NodeApi = app-scoped singleton) ⇒ survives start/stop;
    /// injected into each `EventSink` via `with_metrics`, snapshotted by
    /// the [`NodeApi::metrics`] method for on-device diagnosis of silent loss.
    metrics: Arc<Metrics>,
    /// `FFI-CONFIG-ERRORS-SWALLOWED`: how the LAST load of
    /// `config.toml` ended. `None` — no substitution happened (the file was parsed, or absent,
    /// which is legitimate and means "all defaults"). `Some` — the node came up on
    /// defaults, and the user's settings were not applied.
    ///
    /// A field, not an event: a `warn!` in logcat is read by the developer, not by
    /// the phone's owner, and until 2026-09-01 the fact of the substitution never surfaced
    /// at all. A sync `Mutex` (not tokio) — written from the `spawn_blocking` arm and
    /// read by a synchronous getter; `await` is not held under the lock.
    config_fallback: std::sync::Mutex<Option<ConfigFallback>>,
    /// META-1: delivery (propagation) node hash handed over by the app, laid
    /// over `config.toml` in [`Self::prepare_node`]. Android keeps the hash
    /// sealed in prefs instead of the plaintext file; `None` = no override,
    /// the file decides (CLI).
    propagation_node_hex: std::sync::Mutex<Option<String>>,
}

/// `FFI-CONFIG-ERRORS-SWALLOWED`: the reason why the node runs on a different
/// config than the one the user asked for.
///
/// **Why not a single line of text.** `kind` is a machine discriminator
/// ([`NodeApi::config_error_kind`], the same three `ConfigError` branches), by it
/// Kotlin picks the wording and the hint; `detail` is the technical string
/// from the loader for the "details" view.
///
/// **About secrets.** `detail` is the `Display` of `ConfigError` itself, and it
/// is deliberately narrow: `read`/`malformed` print only the path
/// (`min-node/src/config.rs:805,814`), `unsupported` prints the path and
/// [`min_node::config::IfacUnsupported`], which lists the segments BY
/// NAME and does not take the passphrase in (`config.rs:854-856`). Parsing TOML
/// with a piece of the line lives in `#[source]` and does not get here.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct ConfigFallback {
    /// `"read"` | `"malformed"` | `"unsupported"`.
    pub kind: String,
    /// Technical reason from the loader (no secrets, see the type doc block).
    pub detail: String,
    /// Path to the file that was not applied.
    pub path: String,
}

/// Default logcat-layer filter for the dev build (`debug_assertions` enabled).
/// FT-net bug-1 diagnostics: `min_transport` discovery logs
/// (`"discovery started"` with ifname/mcast address, `"peer alive"`) are needed in
/// `adb logcat -s min` during a 2-device check of "devices do not see each other".
#[cfg_attr(not(target_os = "android"), allow(dead_code))]
const ANDROID_LOG_FILTER_DEV: &str = "info,min_transport=debug,min_node=debug";

/// Default filter of the logcat layer for the release build.
///
/// `FFI-RELEASE-LOGS-TO-LOGCAT`: previously [`ANDROID_LOG_FILTER_DEV`] was set
/// unconditionally, and the release build spilled `source_hash`/`link_id` into logcat at
/// `info` level. `MinApp.onCreate` promises "zero logs in logcat" — a promise
/// was kept only by Timber (Kotlin); the Rust half broke it. `RUST_LOG`
/// still overrides it (not set on a device, set in the emulator).
#[cfg_attr(not(target_os = "android"), allow(dead_code))]
const ANDROID_LOG_FILTER_RELEASE: &str = "off";

/// Which of the two defaults to take. Factored into a function of a boolean input so that
/// **both** branches are checked by a host test: `cfg!(debug_assertions)` under
/// `cargo test` is always true, and an inline `if` would be untestable.
#[cfg_attr(not(target_os = "android"), allow(dead_code))]
fn android_log_filter_default(debug_build: bool) -> &'static str {
    if debug_build {
        ANDROID_LOG_FILTER_DEV
    } else {
        ANDROID_LOG_FILTER_RELEASE
    }
}

#[cfg(test)]
mod logcat_filter_tests;

/// FT-net bug-1 diagnostics: route `tracing` → Android logcat once
/// (tag `min`). Default filter — [`android_log_filter_default`]
/// (release: `off`); overridden by `RUST_LOG`.
/// minSdk 26 ⇒ `paranoid-android` without `api-30` (the base `__android_log_write`).
#[cfg(target_os = "android")]
fn init_android_tracing() {
    use std::sync::Once;
    use tracing_subscriber::prelude::*;
    static INIT: Once = Once::new();
    INIT.call_once(|| {
        let filter = tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| {
            tracing_subscriber::EnvFilter::new(android_log_filter_default(cfg!(debug_assertions)))
        });
        let layer = paranoid_android::layer("min")
            .with_ansi(false)
            .with_filter(filter);
        // `try_init` — do not panic if a subscriber is already set (a double new()).
        let _ = tracing_subscriber::registry().with(layer).try_init();
    });
}

/// On non-android (host tests / `min-cli`) — a no-op: the CLI sets up its own fmt subscriber.
#[cfg(not(target_os = "android"))]
fn init_android_tracing() {}

/// PROD-OBS-CRASH Part 2: snapshot of the node's lifetime counters for on-device
/// diagnosis (the silent-loss channel `FT-net4-2/7`). `u64` → Kotlin `ULong`.
#[derive(Debug, Clone, uniffi::Record)]
pub struct NodeMetrics {
    /// Incoming LXMF delivered to the app (live + drain from the spool).
    pub rx_messages: u64,
    /// Outgoing wire broadcasts.
    pub tx_messages: u64,
    /// UI events lost on overflow of the bounded lane.
    pub dropped_events: u64,
    /// Incoming messages deferred to the spool because the DEK was locked.
    pub spooled_messages: u64,
    /// Inbound BLE chunks lost because the core's inbound lane was full.
    pub ble_chunks_dropped: u64,
}

#[uniffi::export]
impl NodeApi {
    /// Create the node handle rooted at `config_dir` (see the crate docs for
    /// the layout). `dek` is the 32-byte device key that seals files at rest;
    /// `None` keeps them in plaintext. Fails with `InvalidArgument` if `dek`
    /// is not 32 bytes. The node is not started; call a `start_*` method.
    #[uniffi::constructor]
    pub fn new(config_dir: String, dek: Option<Vec<u8>>) -> Result<Arc<Self>, FfiError> {
        // FT-net bug-1 diagnostics: route tracing → logcat once
        // (no-op on non-android). NodeApi is an app-scoped singleton ⇒ the call
        // at process start, before discovery.
        init_android_tracing();
        // The DEK comes from OUR Android Keystore (Slice 3) — always exactly
        // 32B (AES-256). A wrong length = a caller bug → FfiError
        // (a panic instead would give an `InternalException` without a named cause).
        let dek = dek
            .map(|d| {
                <[u8; 32]>::try_from(d.as_slice()).map_err(|_| {
                    FfiError::InvalidArgument("SEC-1 DEK must be exactly 32 bytes (AES-256)".into())
                })
            })
            .transpose()?;
        // Worker cap of 2 — a mobile device does not need excess parallelism
        // (the node is mostly I/O-bound), while in parallel tests
        // a `num_cpus` default would inflate the total worker count to
        // hundreds and cause flakes on waits via `recv_event`.
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .map_err(|e| FfiError::Transport(format!("failed to create tokio runtime: {e}")))?;
        let api = Arc::new(Self {
            config_dir: PathBuf::from(config_dir),
            dek: std::sync::Mutex::new(match dek {
                Some(d) => DekState::Unlocked(Zeroizing::new(d)),
                None => DekState::Absent,
            }),
            runtime: std::sync::Mutex::new(Some(runtime)),
            state: Mutex::new(None),
            events_rx: Mutex::new(None),
            receipts_rx: Mutex::new(None),
            ble_inbound: Mutex::new(None),
            ble_outbound: Mutex::new(None),
            metrics: Arc::new(Metrics::default()),
            config_fallback: std::sync::Mutex::new(None),
            propagation_node_hex: std::sync::Mutex::new(None),
        });
        // `FFI-CONFIG-ERRORS-SWALLOWED`: read the config IMMEDIATELY, rather than waiting for
        // the first `start_*`. Otherwise the screen has no answer to "were my
        // settings applied" at exactly the moment the app opened and the node
        // is not yet running — that is, in the most common case. The cost is one parse
        // of a small TOML per process; it does not change the startup outcome (the value is only
        // remembered), and each `start_*` updates it afterwards.
        let _ = api.load_config();
        Ok(api)
    }

    /// `FFI-CONFIG-ERRORS-SWALLOWED`: whether the user's settings were applied.
    ///
    /// `None` — applied (or the file is absent, which means "all defaults").
    /// `Some` — the node IS RUNNING, but on defaults: `config.toml` did not parse, and
    /// what it asked for (relay mode, propagation node, IFAC) is now
    /// switched off. Staying silent about this is not allowed — until 2026-09-01 the fact went only
    /// into a
    /// `warn!`, that is, nowhere.
    ///
    /// It is exposed via a getter, not an event: the value survives start/stop and
    /// the screen reads it at any moment, whereas an event would have to be caught
    /// exactly at the moment of startup. It is updated on every config load
    /// (`prepare_node` in every `start_*`, plus `ble_power_mode`), so
    /// a file corrected by the user clears the banner.
    ///
    /// Variant 4 (`Config::resolve_ifac() -> Result`, 6 sites → `Transport`)
    /// this does NOT replace or cancel it: it refuses at the point of use,
    /// when the node has already come up on defaults, whereas here the reason is named.
    pub fn config_fallback(&self) -> Option<ConfigFallback> {
        match self.config_fallback.lock() {
            Ok(guard) => guard.clone(),
            // A poisoned mutex = nothing to say, but staying silent is worse than
            // erring toward alarm: this is exactly the case that this line was
            // added for.
            Err(poisoned) => poisoned.into_inner().clone(),
        }
    }

    /// META-1: set the delivery (propagation) node hash, overriding
    /// `[propagation] node_dest_hex` of `config.toml`. Blank turns the
    /// offline leg off; `None` drops the override. Applied on the next
    /// `start_*`.
    pub fn set_propagation_node_hex(&self, hex: Option<String>) {
        let mut guard = match self.propagation_node_hex.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        };
        *guard = hex;
    }

    /// PROD-OBS-CRASH Part 2: snapshot of the rx/tx/dropped/spooled counters
    /// (process lifetime). Does not require an active node — the counters live on `NodeApi`,
    /// they survive start/stop.
    pub fn metrics(&self) -> NodeMetrics {
        let m = self.metrics.snapshot();
        NodeMetrics {
            rx_messages: m.rx,
            tx_messages: m.tx,
            dropped_events: m.dropped,
            spooled_messages: m.spooled,
            ble_chunks_dropped: m.ble_inbound_dropped,
        }
    }

    // ---- Identity (sync, Phase 1) ----
}

/// `TRANSPORT-BATTERY-AWARE`: force `Platform::HasBattery` — every device
/// this `.so` actually ships to (arm64-v8a / x86_64 Android) has a battery.
/// Split by `target_os`, not by "which caller", the same way as
/// [`init_android_tracing`]: this same source also builds as a native host
/// binary for `cargo test -p min-ffi`, and its integration tests (e.g.
/// `tests/offline_queue.rs`) reach [`NodeApi::finalize_start`] directly via
/// `start_listen`/`start_client` — a `cfg`-free assignment there forced
/// `HasBattery` on those host test nodes too, with no test ever calling
/// [`NodeApi::set_power_state`], which fail-closed `power::should_relay` at
/// every receive-arm call site (`min-node`'s `node.rs`, `recv_announce.rs`)
/// and broke `queued_message_is_delivered_after_the_transport_comes_back`.
/// A Linux/CLI/test caller keeps `PowerConfig::default()`'s
/// `Platform::NoBattery`.
#[cfg(target_os = "android")]
fn force_android_battery_platform(
    mut config: min_node::config::Config,
) -> min_node::config::Config {
    config.power.platform = min_node::power::Platform::HasBattery;
    config
}

/// On not-android (host tests / `min-cli`) — no-op: keeps `PowerConfig::
/// default()`'s `Platform::NoBattery`.
#[cfg(not(target_os = "android"))]
fn force_android_battery_platform(config: min_node::config::Config) -> min_node::config::Config {
    config
}

impl NodeApi {
    /// The common tail of every `start_*` method: builds the cancel token, the
    /// three channels and the `NodeContext`, publishes the receiver ends (and,
    /// for BLE transports, the `BleRadioPort`), then spawns `node_loop` with
    /// the ready `transport` (the one part each caller builds itself) and
    /// stores `RunState` in the guard the caller **already holds**. TOCTOU
    /// invariant: the caller holds the guard from its `AlreadyRunning` check
    /// and passes `&mut *guard` here, so no other node can start between the
    /// check and the spawn. These lines used to be copied into the `start_*`
    /// methods verbatim (only the transport differed). Lives in a private (not
    /// `#[uniffi::export]`) block: the arguments (`RunState`, `NodeContext`
    /// fields, `MultiTransport`) are not uniffi-liftable.
    #[allow(clippy::too_many_arguments)]
    async fn finalize_start(
        &self,
        guard: &mut Option<RunState>,
        identity: String,
        me: PrivateIdentity,
        my_lxmf_dest: Destination,
        store: min_store::Store,
        config: min_node::config::Config,
        transport: MultiTransport,
        ble_port: Option<BleRadioPort>,
    ) -> Result<(), FfiError> {
        // `config.power.platform` is `#[serde(skip)]` — a platform fact, not
        // something `config.toml` can state — and every `start_*` FFI method
        // funnels through here, so this is the single point that forces it;
        // see [`force_android_battery_platform`] for why it is `cfg`-split.
        let config = force_android_battery_platform(config);
        let cancel = CancellationToken::new();
        let (events_tx, events_rx) = mpsc::channel::<CoreEvent>(EVENTS_BUFFER);
        let (receipts_tx, receipts_rx) = mpsc::unbounded_channel::<CoreEvent>();
        let (commands_tx, commands_rx) = mpsc::channel::<CoreCommand>(COMMANDS_BUFFER);
        let my_propagation_dest = if config.propagation.enabled {
            Destination::single_input(&me.public(), LXMF_APP, &[PROPAGATION_ASPECT]).ok()
        } else {
            None
        };
        let ctx = NodeContext {
            clock: Default::default(),
            identity_name: identity,
            me,
            my_lxmf_dest,
            my_propagation_dest,
            store,
            seconds: 0,
            config,
            events_tx: Some(
                EventSink::new(events_tx, receipts_tx).with_metrics(self.metrics.clone()),
            ),
            shutdown: Some(cancel.clone()),
            commands: Some(commands_rx),
        };

        // `FFI-START-DROP-ORPHANS-NODE-LOOP`: every await of this function
        // comes before the drains and the spawn. The caller's future can be
        // dropped at any await (a cancelled Kotlin coroutine frees it). When
        // these receiver locks were taken after the spawn, a drop here left a
        // `node_loop` running with no `RunState`: `stop()` could not reach it
        // and the next start spawned a second one. Dropped here now, the start
        // has spawned nothing and has not run the roster drain below, which
        // clears pending markers; the receivers it published have no senders
        // left and read as an idle node. The spawn and the `RunState` store
        // run in one poll.
        *self.events_rx.lock().await = Some(events_rx);
        *self.receipts_rx.lock().await = Some(receipts_rx);
        if let Some(port) = ble_port {
            *self.ble_inbound.lock().await = Some(port.inbound_tx);
            *self.ble_outbound.lock().await = Some(port.outbound_rx);
        }

        // `SEND-WITHOUT-TRANSPORT-NOT-PERSISTED`: draining what was written while not
        // a single transport was enabled, is now done by `node_loop` itself
        // (`AWAITING-TRANSPORT-DRAIN-CAP-64` — see `drain_awaiting_transport_at_startup`
        // in `min-node`), right after constructing `NodeLoopState`, before the
        // main `select!`. This line is no longer needed here: `node_loop`
        // dispatches directly, bypassing the command channel and its limit.
        //
        // `GROUP-CHANNEL-SEND-WITHOUT-TRANSPORT-LOST`: the same for the two
        // remaining senders — `send_group_message` and both branches of
        // `roster_post`. The waiting rows live in chats (`group_inbox` /
        // `roster_posts`), not in `outbox`, so they are drained separately too.
        // ⚠️ These two still go through the command channel and share its
        // `COMMANDS_BUFFER` (64) — 1-1 no longer takes part of the budget
        // (see above), but the limit itself for groups/rosters remains: it has
        // the same class of problem that `AWAITING-TRANSPORT-DRAIN-CAP-64` fixed,
        // just not the same instance. This edit did not extend it; a separate
        // task for the remainder has not been opened yet.
        drain_pending_group_messages(&ctx.store, &commands_tx);
        drain_pending_roster_posts(&ctx.store, &ctx.me, &commands_tx);

        let runtime_handle = self.runtime_handle()?;
        let join = runtime_handle.spawn(async move { node_loop(transport, ctx).await });
        *guard = Some(RunState {
            cancel,
            join,
            commands_tx,
        });
        Ok(())
    }

    /// REFACTOR-1: a single helper for all `NodeApi` send methods — take the lock
    /// on `state`, check `Running`, non-blocking `try_send` of the command into
    /// `commands_tx`. Error semantics are identical to the inline variant: `Full →
    /// Transport("command buffer full")`, `Closed → NotRunning`. Helper
    /// returns `NotRunning` if the node is not running; lock-aware methods with
    /// best-effort semantics (`lock_dek`/`unlock_dek`) hold their own
    /// `if let Some(state)` and do NOT use this helper.
    /// Unit 12: the own LXMF dest-hash by identity name.
    fn saved_dest_hash(&self, identity: &str) -> Result<[u8; ADDRESS_LEN], FfiError> {
        let path = self.identity_path(identity)?;
        if !path.exists() {
            return Err(FfiError::NotFound(identity.to_string()));
        }
        let id = self.read_identity(&path)?;
        let dest = Destination::single_input(&id.public(), LXMF_APP, LXMF_ASPECTS)
            .map_err(|e| FfiError::Identity(format!("lxmf destination: {e}")))?;
        parse_dest_hash(&dest.hex_hash())
    }

    async fn dispatch_command(&self, cmd: CoreCommand) -> Result<(), FfiError> {
        let guard = self.state.lock().await;
        let state = guard.as_ref().ok_or(FfiError::NotRunning)?;
        state.commands_tx.try_send(cmd).map_err(|e| match e {
            mpsc::error::TrySendError::Full(_) => {
                FfiError::Transport("command buffer full".to_string())
            }
            mpsc::error::TrySendError::Closed(_) => FfiError::NotRunning,
        })?;
        Ok(())
    }

    /// Step 6 S3: Kotlin radio → core. One inbound `BleInbound`
    /// (non-blocking `try_send` — backpressure drop like UDP). In
    /// a private (NOT `#[uniffi::export]`) block: `BleInbound` is
    /// a foreign type, not uniffi-liftable; the exported wrappers
    /// (`ble_peer_connected`/`ingest_ble_chunk`/…) take uniffi types.
    async fn push_ble_inbound(&self, ev: BleInbound) -> Result<(), FfiError> {
        let guard = self.ble_inbound.lock().await;
        let tx = guard.as_ref().ok_or(FfiError::NotRunning)?;
        tx.try_send(ev).map_err(|e| match e {
            mpsc::error::TrySendError::Full(_) => {
                // TASK-274: Kotlin drops this error; the count is what shows the loss.
                self.metrics
                    .ble_inbound_dropped
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                FfiError::Transport("ble inbound buffer full".to_string())
            }
            mpsc::error::TrySendError::Closed(_) => FfiError::NotRunning,
        })
    }

    /// SEC-13: path of the identity file under the hashed stem.
    fn identity_path(&self, name: &str) -> Result<PathBuf, FfiError> {
        identity_file_path(&self.config_dir, name)
    }

    /// SEC-1: atomic write of `bytes` with mode 0600 — we write to `<path>.tmp`
    /// (0600 + fsync) and then `rename` (atomic on one filesystem). A crash
    /// mid-write will NOT leave a truncated/broken key file.
    /// The parent dir is created with 0700.
    fn atomic_write_0600(path: &std::path::Path, bytes: &[u8]) -> Result<(), FfiError> {
        use std::io::Write;
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        let io = |e: std::io::Error| FfiError::Io(e.to_string());
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() && !parent.exists() {
                std::fs::create_dir_all(parent).map_err(io)?;
                let mut perms = std::fs::metadata(parent).map_err(io)?.permissions();
                perms.set_mode(0o700);
                std::fs::set_permissions(parent, perms).map_err(io)?;
            }
        }
        let mut tmp = path.to_path_buf().into_os_string();
        tmp.push(".tmp");
        let tmp = PathBuf::from(tmp);
        {
            let mut f = std::fs::OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(true)
                .mode(0o600)
                .open(&tmp)
                .map_err(io)?;
            f.write_all(bytes).map_err(io)?;
            f.sync_all().map_err(io)?;
        }
        std::fs::rename(&tmp, path).map_err(io)
    }

    /// Save an identity: sealed under the device DEK (if set) or legacy
    /// plaintext. `force=false` + an existing file → `AlreadyExists`
    /// (semantics as in `save_identity` — a silent overwrite = a lost key).
    fn write_identity(
        &self,
        path: &std::path::Path,
        id: &PrivateIdentity,
        force: bool,
    ) -> Result<(), FfiError> {
        // SEC-9: dek_unlocked() reads the Mutex'd value under a short lock.
        // `Locked` ⇒ refusal, NOT the `None` branch (a plaintext key write).
        match self.dek_unlocked()? {
            Some(dek) => {
                if path.exists() && !force {
                    return Err(FfiError::AlreadyExists(path.display().to_string()));
                }
                // SEC-4: see the id_priv binding above in init_with_mnemonic.
                let id_priv = id.private_bytes();
                let blob = at_rest::seal(&id_priv[..], &dek, ID_AT_REST_DOMAIN, ID_AT_REST_PLACE);
                Self::atomic_write_0600(path, &blob)
            }
            None => Ok(save_identity(path, id, force)?),
        }
    }

    /// Load an identity, auto-detecting the format (marker `MNK1` → sealed,
    /// otherwise 64B plaintext). A plaintext file is read only without a
    /// device DEK: under a DEK it is refused, not resealed (TASK-174).
    fn read_identity(&self, path: &std::path::Path) -> Result<PrivateIdentity, FfiError> {
        Self::read_identity_with_dek(path, self.dek_copy())
    }

    /// PROD-ASYNC-BLOCKING-IO: a version of `read_identity` without `&self` — it takes
    /// an already taken byte copy of the DEK ⇒ it is called from a `spawn_blocking` closure
    /// (`'static`, does not hold the node's Mutexes on the blocking pool).
    fn read_identity_with_dek(
        path: &std::path::Path,
        dek_opt: Option<[u8; 32]>,
    ) -> Result<PrivateIdentity, FfiError> {
        let buf = std::fs::read(path).map_err(|e| FfiError::Io(e.to_string()))?;
        if at_rest::is_sealed(&buf) {
            let dek = dek_opt.as_ref().ok_or_else(|| {
                FfiError::Identity("identity sealed, but DEK not provided".into())
            })?;
            let bytes = at_rest::unseal(&buf, dek, ID_AT_REST_DOMAIN, ID_AT_REST_PLACE)?;
            let arr = <[u8; 64]>::try_from(bytes.as_slice()).map_err(|_| {
                FfiError::Identity(format!("sealed identity bad len {}", bytes.len()))
            })?;
            return Ok(PrivateIdentity::from_private_bytes(&arr));
        }
        if dek_opt.is_some() {
            return Err(FfiError::Identity(
                "identity is plaintext, but a device DEK is set".into(),
            ));
        }
        // Plaintext: exactly 64B (X25519||Ed25519).
        let arr = <[u8; 64]>::try_from(buf.as_slice())
            .map_err(|_| FfiError::Identity(format!("identity bad size {}", buf.len())))?;
        Ok(PrivateIdentity::from_private_bytes(&arr))
    }

    /// SEC-13: path of the sealed-entropy file under the hashed stem.
    fn seed_path(&self, name: &str) -> Result<PathBuf, FfiError> {
        seed_file_path(&self.config_dir, name)
    }

    /// Seal the 128-bit mnemonic entropy under the device DEK (a separate
    /// at-rest domain `MNEMONIC_AT_REST_DOMAIN`). Without a DEK — no-op (honestly:
    /// plaintext entropy at-rest is not allowed; the mnemonic is handed out only on create).
    fn write_sealed_entropy(&self, name: &str, phrase: &str, force: bool) -> Result<(), FfiError> {
        // SEC-9: dek_unlocked() — a short Mutex lock; `Locked` ⇒ refusal,
        // NOT a silent no-op of the `None` branch.
        let Some(dek) = self.dek_unlocked()? else {
            return Ok(());
        };
        let path = self.seed_path(name)?;
        if path.exists() && !force {
            return Err(FfiError::AlreadyExists(path.display().to_string()));
        }
        let entropy =
            mnemonic::phrase_to_entropy(phrase).map_err(|e| FfiError::Identity(e.to_string()))?;
        let blob = at_rest::seal(
            &entropy,
            &dek,
            MNEMONIC_AT_REST_DOMAIN,
            MNEMONIC_AT_REST_PLACE,
        );
        Self::atomic_write_0600(&path, &blob)
    }

    /// Path to the `messages.db` of identity `name`.
    ///
    /// `FFI-OPEN-STORE-CREATES-ON-READ`: the method did not call `validate_identity_name`
    /// (unlike `identity_file_path`/`seed_file_path`) and unconditionally did
    /// `create_dir_all` ⇒ any READING FFI call with a typo in the name silently
    /// created a directory and a full empty DB with all migrations. Validation on the
    /// production path happened by chance — via `prepare_node`, which calls
    /// `identity_path` earlier; 17 sites via `open_store` did not call it at all.
    /// Without validation `history("../evil")` created a directory and a DB **outside**
    /// `config_dir`.
    ///
    /// ⚠️ Remainder: a valid but unknown name (typo `alcie`) still
    /// creates an empty store — the contract "nonexistent store → `Ok(vec![])`"
    /// is frozen by `ffi_lifecycle::history_empty_when_no_store` and changes
    /// the behaviour of 17 FFI methods together with the Kotlin side.
    fn store_path(&self, name: &str) -> Result<PathBuf, FfiError> {
        validate_identity_name(name)?;
        let dir = self.config_dir.join(name);
        std::fs::create_dir_all(&dir).map_err(|e| FfiError::Io(e.to_string()))?;
        Ok(dir.join("messages.db"))
    }

    /// ROSTER R-S3 — open `messages.db` under the current identity with the device DEK
    /// (if set). Used by the roster_* FFI methods; node_loop holds
    /// its own Store inside `min_node::NodeContext`.
    fn open_store(&self, identity: &str) -> Result<min_store::Store, FfiError> {
        let path = self.store_path(identity)?;
        min_store::Store::open(&path, self.dek_unlocked()?)
            .map_err(|e| FfiError::Store(e.to_string()))
    }

    /// Load `config.toml` from `<config_dir>/config.toml`. Absence of the
    /// file → default (silent). A parse error → warn + default, so that
    /// an everyday typo does not block the node from starting.
    ///
    /// `FFI-CONFIG-ERRORS-SWALLOWED`: the fact of substitution is remembered in
    /// [`NodeApi::config_fallback`], otherwise it stays only in logcat.
    fn load_config(&self) -> min_node::config::Config {
        let (config, fallback) = Self::load_config_reporting(&self.config_dir.join("config.toml"));
        self.remember_config_fallback(fallback);
        config
    }

    /// `FFI-CONFIG-ERRORS-SWALLOWED`: the same fallback as before (`warn` +
    /// default, the node starts — the decision 2026-09-01, fail-closed
    /// rejected), but now it RETURNS the fact of substitution, not only
    /// prints it.
    ///
    /// A pair, not a `Result`: the caller always needs the config — and on a substitution
    /// too. A `Result` would force everyone to decide again whether to start, and
    /// exactly this way the rejected fail-closed would come back.
    fn load_config_reporting(
        path: &std::path::Path,
    ) -> (min_node::config::Config, Option<ConfigFallback>) {
        match min_node::config::Config::load_or_default(path) {
            Ok(cfg) => (cfg, None),
            Err(e) => {
                let kind = Self::config_error_kind(&e);
                tracing::warn!(error = %e, kind,
                    path = %path.display(),
                    "failed to parse config.toml, falling back to defaults");
                (
                    min_node::config::Config::default(),
                    Some(ConfigFallback {
                        kind: kind.to_string(),
                        detail: e.to_string(),
                        path: path.display().to_string(),
                    }),
                )
            }
        }
    }

    /// Remember the outcome of the last load. `None` is written too — otherwise
    /// a config corrected by the user would leave the banner hanging forever.
    fn remember_config_fallback(&self, fallback: Option<ConfigFallback>) {
        if let Ok(mut guard) = self.config_fallback.lock() {
            *guard = fallback;
        }
    }

    /// `NODE-CONFIG-ERRORS-UNTYPED`: the short name of the refusal reason — the discriminator
    /// "typo in the file" versus "the file asks for something unsupported", taken by
    /// the VALUE of the error, not by a substring of its text.
    ///
    /// The parsing is exhaustive on purpose: a new `ConfigError` variant will not slip
    /// silently into the "other" branch — it will not compile here.
    ///
    /// ⚠️ It does NOT change the fallback. `load_config_reporting` substituted the config
    /// with defaults before and still does — the fork `FFI-CONFIG-ERRORS-SWALLOWED`
    /// was decided on 2026-09-01 in favour of option 3 ("say it in the
    /// interface"), and this discriminator is WHAT is said there: it goes
    /// into [`ConfigFallback::kind`] and out via
    /// [`NodeApi::config_fallback`].
    fn config_error_kind(err: &min_node::config::ConfigError) -> &'static str {
        use min_node::config::ConfigError;
        match err {
            ConfigError::Read { .. } => "read",
            ConfigError::Malformed { .. } => "malformed",
            ConfigError::Unsupported { .. } => "unsupported",
        }
    }

    /// PROD-ASYNC-BLOCKING-IO: prepare the node (identity + Store + config) on the
    /// blocking pool via `spawn_blocking`. On a 2-worker mobile
    /// runtime a synchronous SQLite migrate / identity decrypt right on the worker
    /// = starvation of the executor; `spawn_blocking` frees the worker for the time
    /// of the blocking FS/SQLite work (the calling `start_*` holds `self.state`,
    /// but the worker yields at `.await` ⇒ the guard's TOCTOU invariant is intact, and
    /// the starvation is removed). Path derivation (a small stat/mkdir) stays on the worker.
    async fn prepare_node(
        &self,
        identity: &str,
    ) -> Result<(PrivateIdentity, min_store::Store, min_node::config::Config), FfiError> {
        let id_path = self.identity_path(identity)?;
        if !id_path.exists() {
            return Err(FfiError::NotFound(identity.to_string()));
        }
        let store_path = self.store_path(identity)?;
        let config_path = self.config_dir.join("config.toml");
        let dek = self.dek_unlocked()?;
        let (me, store, config, fallback) = tokio::task::spawn_blocking(move || {
            let me = Self::read_identity_with_dek(&id_path, dek)?;
            let store = min_store::Store::open(&store_path, dek)
                .map_err(|e| FfiError::Store(e.to_string()))?;
            let (config, fallback) = Self::load_config_reporting(&config_path);
            Ok::<_, FfiError>((me, store, config, fallback))
        })
        .await
        .map_err(|e| FfiError::Io(format!("prepare_node join: {e}")))??;
        // `FFI-CONFIG-ERRORS-SWALLOWED`: we remember AFTER the join — the closure
        // has no `self` by construction (it is `move` and outlives the worker).
        self.remember_config_fallback(fallback);
        Ok((me, store, self.with_app_overrides(config)))
    }

    /// META-1: lay the app-held settings over the loaded `config.toml`.
    fn with_app_overrides(&self, mut config: min_node::config::Config) -> min_node::config::Config {
        let hex = match self.propagation_node_hex.lock() {
            Ok(guard) => guard.clone(),
            Err(poisoned) => poisoned.into_inner().clone(),
        };
        if let Some(hex) = hex {
            let hex = hex.trim();
            config.propagation.node_dest_hex = (!hex.is_empty()).then(|| hex.to_string());
        }
        config
    }

    /// SEC-9: get a byte copy of the current DEK to pass to
    /// `min_store::Store::open` (signature `Option<[u8; 32]>` by value).
    /// The Mutex is held briefly — the copy is made under the lock, which
    /// is released at once. If `lock_dek()` has already fired → `None`.
    ///
    /// Called ONLY from fail-closed paths, where `None` already means refusal
    /// (`read_identity_with_dek`, `identity_mnemonic`: a sealed file without a DEK →
    /// `Err`). Where `None` means "work in the open", use
    /// [`Self::dek_unlocked`].
    fn dek_copy(&self) -> Option<[u8; 32]> {
        match self.dek.lock() {
            Ok(g) => match &*g {
                DekState::Unlocked(k) => Some(**k),
                DekState::Absent | DekState::Locked => None,
            },
            Err(_) => None,
        }
    }

    /// SEC-9 `FFI-DEK-NONE-CONFLATES-LOCKED-AND-ABSENT`: a DEK for operations
    /// where `None` means "passthrough / in plaintext" — above all
    /// `min_store::Store::open`. It distinguishes the legitimate legacy mode
    /// (`Absent` → `Ok(None)`) from a wiped key (`Locked` → `Err`), which
    /// `dek_copy()` merged into one `None`.
    fn dek_unlocked(&self) -> Result<Option<[u8; 32]>, FfiError> {
        match self.dek.lock() {
            Ok(g) => match &*g {
                DekState::Unlocked(k) => Ok(Some(**k)),
                DekState::Absent => Ok(None),
                DekState::Locked => Err(FfiError::DekLocked),
            },
            // A poisoned mutex = DEK state unknown ⇒ fail-closed.
            Err(_) => Err(FfiError::DekLocked),
        }
    }

    fn runtime_handle(&self) -> Result<tokio::runtime::Handle, FfiError> {
        let guard = self
            .runtime
            .lock()
            .map_err(|_| FfiError::Transport("runtime mutex poisoned".to_string()))?;
        let rt = guard
            .as_ref()
            .ok_or_else(|| FfiError::Transport("runtime already shut down".to_string()))?;
        Ok(rt.handle().clone())
    }
}

impl Drop for NodeApi {
    fn drop(&mut self) {
        // IDEXPORT #1 (advisor #4): the DEK is zeroed on drop — otherwise
        // "zeroize DEK in-memory" at logout would be a lie. The S3 resettable holder
        // drops the Arc<NodeApi> on logout → this Drop wipes the key.
        // SEC-9: the field is now Mutex<DekState> — the Zeroizing Drop itself
        // zeroes it; an explicit replacement with `Locked` guarantees execution
        // even if the Mutex is poisoned (best-effort).
        if let Ok(mut guard) = self.dek.lock() {
            *guard = DekState::Locked;
        }
        // shutdown_background: if NodeApi is dropped from a tokio context (Kotlin
        // coroutine), the ordinary Runtime::drop panics. The background variant
        // neither blocks nor panics. Worst case — background tasks will finish up.
        if let Ok(mut guard) = self.runtime.lock() {
            if let Some(rt) = guard.take() {
                rt.shutdown_background();
            }
        }
    }
}

/// A stable URL format of the peer address for FFI. We do not rely on `Debug`
/// (it is not stable across std/min-transport releases):
/// - TCP → `tcp://127.0.0.1:54321`
/// - UDP → `udp://[fe80::1%eth0_index]:port` (link-local IPv6 with scope_id).
/// - BLE → `ble://<hex>` ([`ADDRESS_LEN`]-byte identity hash, D2; NOT a MAC).
fn fmt_transport_addr(addr: &TransportAddr) -> String {
    match addr {
        TransportAddr::Tcp(sock) => format!("tcp://{sock}"),
        TransportAddr::Udp { addr, scope_id } => {
            format!("udp://[{addr}%{scope_id}]")
        }
        TransportAddr::Ble(id) => format!("ble://{}", hex::encode(id)),
    }
}

/// Parse a hex string destination_hash into `[u8; ADDRESS_LEN]`. Error → `InvalidArgument`.
/// One point where `KnownDest` becomes a [`PqBinding`]. Both public
/// forms (single and batch) must answer IDENTICALLY, so the rule
/// lives here in a single instance.
fn binding_of(
    store: &min_store::Store,
    peer_hash: [u8; ADDRESS_LEN],
) -> Result<PqBinding, min_store::StoreError> {
    Ok(match store.known_dest_get(peer_hash)? {
        Some(kd) if kd.is_pq_bound() => PqBinding::Bound,
        Some(_) => PqBinding::CoreOnly,
        None => PqBinding::Unknown,
    })
}

fn parse_dest_hash(hex_str: &str) -> Result<[u8; ADDRESS_LEN], FfiError> {
    let bytes = hex::decode(hex_str.trim())
        .map_err(|e| FfiError::InvalidArgument(format!("recipient_hash not valid hex: {e}")))?;
    if bytes.len() != ADDRESS_LEN {
        return Err(FfiError::InvalidArgument(format!(
            "recipient_hash must be {ADDRESS_LEN} bytes ({} hex chars), got {} bytes",
            ADDRESS_LEN * 2,
            bytes.len()
        )));
    }
    let mut out = [0u8; ADDRESS_LEN];
    out.copy_from_slice(&bytes);
    Ok(out)
}

/// `CHANNEL-S4`: a card hash in hex, [`min_store::channel_discovered::CARD_HASH_LEN`] bytes.
fn parse_card_hash(hex_str: &str) -> Result<[u8; 32], FfiError> {
    hex::decode(hex_str.trim())
        .ok()
        .and_then(|bytes| bytes.try_into().ok())
        .ok_or_else(|| FfiError::InvalidArgument("card hash must be 64 hex chars".into()))
}

/// Step 6 S3: validate the raw BLE peer id (Kotlin sends `Vec<u8>`) —
/// exactly [`ADDRESS_LEN`] bytes of identity hash (D2).
fn ble_peer_id(bytes: &[u8]) -> Result<[u8; ADDRESS_LEN], FfiError> {
    if bytes.len() != ADDRESS_LEN {
        return Err(FfiError::InvalidArgument(format!(
            "ble peer_id must be {ADDRESS_LEN} bytes, got {}",
            bytes.len()
        )));
    }
    let mut out = [0u8; ADDRESS_LEN];
    out.copy_from_slice(bytes);
    Ok(out)
}

/// `BLE-FFI-MTU-UNVALIDATED-PANIC-ABORT`: validate the GATT-MTU that arrived
/// from the Kotlin radio.
///
/// The guard belongs here, not "somewhere". The MTU goes into the `peers` map and from there —
/// into `BleFragmenter::new`, which on `mtu <= HEADER_SIZE` **panics**
/// (a documented invariant, not a runtime input). Before `PROD-FFI-PANIC`, in
/// release `panic = "abort"` was set, and an unchecked number from this boundary
/// would bring the whole process down; today the UniFFI barrier catches such a panic, but
/// hands it over as an `InternalException` instead of a named refusal reason.
/// The Kotlin side clamps its own value
/// (`BleRadioManager.negotiatedMtu`/`onMtuChanged` → `coerceIn(MIN_MTU, MAX_MTU)`),
/// but validation living only on the far half of the seam is not validation:
/// the exported `ble_peer_connected` is called from outside Kotlin by the same tests and
/// any future FFI client.
fn ble_mtu(mtu: u16) -> Result<u16, FfiError> {
    if !(MIN_BLE_MTU..=MAX_BLE_MTU).contains(&mtu) {
        return Err(FfiError::InvalidArgument(format!(
            "ble mtu must be {MIN_BLE_MTU}..={MAX_BLE_MTU}, got {mtu}"
        )));
    }
    Ok(mtu)
}

/// Generate a pseudo-unique `send_id`. Not cryptographically strong — only
/// uniqueness within a single `NodeApi` instance is needed, for the correlation of
/// `SendReceipt`. Format: `snd-<unix_ms>-<rand>`.
fn generate_send_id() -> String {
    use rand::Rng;
    let unix_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis())
        .unwrap_or(0);
    let mut rnd = [0u8; 6];
    rand::rng().fill_bytes(&mut rnd);
    format!("snd-{unix_ms}-{}", hex::encode(rnd))
}

/// Wall-clock unix-ms (for roster/member timestamps). Single source of truth
/// for ROSTER R-S3: clamp to 0 on an impossible backdrift (UNIX_EPOCH in the future).
fn current_time_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
        .unwrap_or(0)
}

// ROSTER R-S3 conversion helpers — UniFFI shapes ↔ min-store shapes.

fn ffi_policy_to_rust(p: FfiRosterPolicy) -> RosterPolicy {
    match p {
        FfiRosterPolicy::Group => RosterPolicy::Group,
    }
}
fn policy_to_ffi(p: RosterPolicy) -> FfiRosterPolicy {
    match p {
        RosterPolicy::Group => FfiRosterPolicy::Group,
    }
}
fn ffi_role_to_rust(r: FfiRosterRole) -> RosterRole {
    match r {
        FfiRosterRole::Owner => RosterRole::Owner,
        FfiRosterRole::Admin => RosterRole::Admin,
        FfiRosterRole::Member => RosterRole::Member,
    }
}
fn role_to_ffi(r: RosterRole) -> FfiRosterRole {
    match r {
        RosterRole::Owner => FfiRosterRole::Owner,
        RosterRole::Admin => FfiRosterRole::Admin,
        RosterRole::Member => FfiRosterRole::Member,
    }
}

fn row_to_info(r: &RosterRow) -> Result<RosterInfo, FfiError> {
    Ok(RosterInfo {
        roster_id_hex: hex::encode(r.roster_id),
        owner_identity_hex: hex::encode(&r.owner_identity),
        owner_dest_hash_hex: lxmf_dest_hash_hex(&r.owner_identity)?,
        name: r.name.clone(),
        policy: policy_to_ffi(r.policy),
        my_role: role_to_ffi(r.my_role),
        created_at_ms: r.created_at_ms,
        joined_at_ms: r.joined_at_ms,
    })
}

fn parse_roster_id_hex(s: &str) -> Result<[u8; 16], FfiError> {
    let v = hex::decode(s).map_err(|e| FfiError::InvalidArgument(format!("roster_id_hex: {e}")))?;
    <[u8; 16]>::try_from(v.as_slice()).map_err(|_| {
        FfiError::InvalidArgument(format!("roster_id_hex: expected 16 bytes, got {}", v.len()))
    })
}

/// A-S4-group-wire S3: 64-hex Ed25519 verifying key (= the author's rel_from in
/// roster-view) → 32B. The canonical blocked_identity for the per-roster block list.
fn parse_ed25519_hex(s: &str) -> Result<[u8; 32], FfiError> {
    let v = hex::decode(s).map_err(|e| FfiError::InvalidArgument(format!("ed25519_hex: {e}")))?;
    <[u8; 32]>::try_from(v.as_slice()).map_err(|_| {
        FfiError::InvalidArgument(format!("ed25519_hex: expected 32 bytes, got {}", v.len()))
    })
}

/// S8c: member identity = hybrid (2016B = core 64 + ML-DSA-65 pub 1952).
/// Android supplies the contact's full bound identity (from its announce) ⇒
/// the roster stores 2016B, addressed by a binding hash.
fn parse_member_identity_hex(s: &str) -> Result<Vec<u8>, FfiError> {
    const HYBRID_LEN: usize = 64 + min_identity::ML_DSA_65_PUB_LEN;
    let v = hex::decode(s)
        .map_err(|e| FfiError::InvalidArgument(format!("member_identity_hex: {e}")))?;
    if v.len() != HYBRID_LEN {
        return Err(FfiError::InvalidArgument(format!(
            "member_identity_hex: expected {HYBRID_LEN} bytes, got {}",
            v.len()
        )));
    }
    Ok(v)
}

/// ROSTER-DESTHASH: the address of a roster member/owner — its **LXMF
/// delivery-dest** ([`ADDRESS_LEN`] bytes), and NOT `PublicIdentity::hash()`.
///
/// Why specifically the delivery-dest: `path_table` is keyed by addresses from announces
/// (`Destination::single_input(id, "lxmf", ["delivery"]).hash`), and the receiving
/// side checks `lxmf.source_hash` — also the delivery-dest
/// (`min-lxmf::lxmf_source_hash`). An identity hash of the same width will never
/// be found in the path table, and the compiler will not notice the substitution: both values are
/// `[u8; ADDRESS_LEN]`.
///
/// The function exists so that the formula lives in one place on the Rust side.
/// The Kotlin mirror (`ui/rosters/RosterHash.kt`, removed by this commit) computed
/// `SHA-256(pubkey)[..16]` and required a 128-character hex — on a live
/// hybrid identity (4032 characters) it returned `null`, and the wire signals
/// `send_roster_remove` / `send_roster_leave` were never sent.
fn lxmf_dest_hash_hex(identity_bytes: &[u8]) -> Result<String, FfiError> {
    let pub_id = PublicIdentity::from_hybrid_bytes(identity_bytes)
        .map_err(|e| FfiError::Identity(format!("roster identity: {e}")))?;
    let dest = Destination::single_input(&pub_id, LXMF_APP, LXMF_ASPECTS)
        .map_err(|e| FfiError::Identity(format!("roster lxmf dest: {e}")))?;
    Ok(dest.hex_hash())
}

/// GROUP-remove-wire: the **core-64** identity of the excluded member goes over the wire
/// ([`min_identity::CORE_PUBLIC_LEN`] bytes = 128 hex) — exactly that much is parsed by
/// the receiving side (`min-node::parse_member_identity_hex`, the gate `len != 128`).
/// The Store, however, holds the hybrid ([`min_identity::HYBRID_PUBLIC_LEN`]), and it is exactly
/// that the UI hands out in `RosterMemberInfo` ⇒ we normalize here, not at the caller:
/// the wire format must not depend on what happened to be at hand in the UI.
fn wire_member_identity_hex(s: &str) -> Result<String, FfiError> {
    let v = hex::decode(s)
        .map_err(|e| FfiError::InvalidArgument(format!("member_identity_hex: {e}")))?;
    if v.len() != min_identity::CORE_PUBLIC_LEN && v.len() != min_identity::HYBRID_PUBLIC_LEN {
        return Err(FfiError::InvalidArgument(format!(
            "member_identity_hex: expected {} or {} bytes, got {}",
            min_identity::CORE_PUBLIC_LEN,
            min_identity::HYBRID_PUBLIC_LEN,
            v.len()
        )));
    }
    Ok(hex::encode(&v[..min_identity::CORE_PUBLIC_LEN]))
}

fn build_identity_info(
    name: &str,
    id: &PrivateIdentity,
    mnemonic: Option<String>,
) -> Result<IdentityInfo, FfiError> {
    let pub_id = id.public();
    let dest = Destination::single_input(&pub_id, LXMF_APP, LXMF_ASPECTS)
        .map_err(|e| FfiError::Identity(format!("lxmf destination: {e}")))?;
    Ok(IdentityInfo {
        name: name.to_string(),
        identity_hash_hex: pub_id.hex_hash(),
        destination_hash_hex: dest.hex_hash(),
        public_key_hex: hex::encode(pub_id.to_bytes()),
        hybrid_identity_hex: hex::encode(id.public_hybrid_bytes()),
        mnemonic,
    })
}

#[cfg(test)]
mod backup_tests;

#[cfg(test)]
mod at_rest_file_tests;

#[cfg(test)]
mod intro_card_error_tests;

#[cfg(test)]
mod width_tests;

#[cfg(test)]
mod roster_dest_hash_tests;

#[cfg(test)]
mod waiting_peer_pair_tests;

#[cfg(test)]
// Printing here is a note on the EXECUTION of the measurement (which branch the loader took),
// not a debug trace in the library; the workspace lint `print_stdout` is lifted
// specifically for this module.
#[allow(clippy::print_stdout)]
mod ifac_two_segment_android_path_tests;

#[cfg(test)]
// Printing here is a note on the EXECUTION of the discriminator (which branch returned
// the loader on each input), not a debug trace in the library;
// the workspace lint `print_stdout` is lifted specifically for this module.
#[allow(clippy::print_stdout)]
mod config_error_kind_tests;

/// `RELEASE-ABORT-MAKES-CATCH-UNWIND-INERT`: a probe for the red arm of the barrier
/// `PROD-FFI-PANIC`. The export is real (the same `#[uniffi::export]`, the same
/// generated scaffolding), but it exists ONLY under `cfg(test)` — in the
/// cdylib that ships in the APK it is absent, and bindgen does not see it.
///
/// It is needed because the barrier cannot be proved by reading: "a panic does not cross
/// the boundary" is a claim about behaviour, and it is closed by a call in which
/// the panic is inside and a status comes out.
#[cfg(test)]
#[uniffi::export]
pub fn ffi_panic_barrier_probe() -> u32 {
    panic!("{PANIC_BARRIER_MARKER}");
}

/// The marker by which the red arm recognises ITS OWN panic, not someone else's error.
#[cfg(test)]
const PANIC_BARRIER_MARKER: &str = "PROD-FFI-PANIC probe: panic inside an export";

#[cfg(test)]
// Printing here is a note on the EXECUTION of the transition (which status code the
// boundary returned), not a debug trace; the workspace lint `print_stdout` is lifted specifically.
#[allow(clippy::print_stdout)]
mod ffi_panic_barrier_tests;

/// `PANIC-IN-BACKGROUND-TASK-IS-SILENT`: before the fix, `recv_event` did not distinguish
/// "`stop()` closed the channel" from "`node_loop` died by itself" — both gave
/// an indistinguishable `None`, and the caller (Kotlin) hung forever, waiting for an event
/// that would never come.
///
/// **Why a bench without network/identity/transport is not a substitute for the subject.**
/// `recv_event`/`event_channel_closed` work only with channels, `state`
/// (`RunState`) and `JoinHandle` — they do not care what exactly runs in
/// the spawned task. The task here holds exactly the clones `events_tx`/
/// `receipts_tx` that a real `node_loop` would hold via `EventSink`
/// (`finalize_start`), and it crashes for real (`panic!`, a real unwind,
/// a real `JoinError`) — it is the same mechanism, tested on a minimal
/// bench, not a restatement of the expected behaviour.
/// TASK-274: Kotlin drops the error of a chunk handed over into a full
/// inbound lane, so the loss is visible only as this count.
#[cfg(test)]
mod ble_inbound_drop_tests;

#[cfg(test)]
mod event_channel_closed_tests;

/// `FFI-OPENS-STORE-BEHIND-NODE`: the guard on the number of direct openings of `min_store::Store`
/// in this file, bypassing `node_loop`/`NodeLoopState`.
///
/// The audit of 2026-09-10 went through each such site on the facts (not by the sign "this
/// is a write"): whether it intersects at least one field of `NodeLoopState`, read
/// or written by a SPECIFIC handler of `node.rs` on an incoming wire event.
/// Five sites (`saved_add`, `saved_delete`, `queue_lxmf_offline`,
/// `queue_group_message_offline`, `queue_roster_post_offline`) are excluded
/// unconditionally — these are already accepted decisions of `SEND-WITHOUT-TRANSPORT-NOT-PERSISTED`
/// / `GROUP-CHANNEL-SEND-WITHOUT-TRANSPORT-LOST`: the node may not exist at all, and
/// the command path then refuses BEFORE the write to the DB. The eight remaining write sites
/// (`intro_card_import`, `roster_create`, `roster_accept`, `roster_add_member`,
/// `roster_remove_member`, `roster_delete`, `roster_block_author`,
/// `roster_unblock_author`) were checked individually:
/// - `intro_card_import` writes `known_destinations` — it is read by
///   `offline_target_inner`/`authorize_sync_dest` (`node.rs`), both take
///   `store: &min_store::Store` DIRECTLY, not via `NodeLoopState`.
/// - All `roster_*` sites write the tables `rosters`/`roster_members`/
///   `roster_blocked_authors` — they are read by `apply_incoming_roster_leave`,
///   `apply_incoming_roster_remove`, `apply_incoming_roster_join`
///   (`roster_join.rs`) and `prepare_relay_packets` (`node.rs`), and ALL four
///   also take `store: &min_store::Store` directly in the signature — not one of them
///   sees `NodeLoopState` at all, so it cannot intersect with its field
///   by construction.
///
/// `PREKEY-ROTATION` S2 (2026-09-14) added one site, `intro_card_export`. It
/// touches no table, only the own-prekey sidecar next to the database, which
/// the node holds in RAM as a `node_loop` local (not a `NodeLoopState` field):
/// it reads the file when present and creates it only when absent. A running
/// node with a file-backed store has already written the file at boot, so the
/// create branch meets a running node only if that boot save failed — a named
/// residual, not a reason to route through `NodeCommand`.
///
/// Result: routing via `NodeCommand` is today not needed for ANY direct
/// opening. This test does not re-open that conclusion — it catches a **future** site
/// added silently: the number below changes ⇒ the test goes red ⇒ the new site must
/// go through the same question (whether it intersects with a field of `NodeLoopState`), and not
/// slip past the decision.
#[cfg(test)]
mod store_open_boundary_tests;

/// `HUNT-C5-residual`: a roster post is "not delivered" to a member when its
/// copy does not fit into the FFI → `node_loop` command queue (`try_send` →
/// `Full` in [`NodeApi::roster_post`]). That is decided here, not at the
/// peer, so the instrument lives here too.
///
/// **Why the node stand-in is not a substitute for the subject.** The fan-out
/// only touches `state.commands_tx`; the task behind it is irrelevant. The
/// stand-in keeps the receiver alive and never drains it, so the queue fill
/// level at the moment of the post is exact instead of a race with a real
/// `node_loop`. Everything about the roster itself (identities, owner,
/// members, their order, the copies) goes through the production exports.
#[cfg(test)]
// The printed lines are proof of execution (queue fill level and what the
// post returned), not a debug trace; the workspace `print_stdout` lint is
// lifted for this module only.
#[allow(clippy::print_stdout)]
mod roster_post_queue_overflow_tests;

/// `FFI-START-DROP-ORPHANS-NODE-LOOP`: a `start_*` future dropped while it
/// waits inside `finalize_start` must not leave a `node_loop` behind. Nothing
/// could stop such a loop: the caller has no `RunState`, so `stop()` answers
/// `NotRunning` and the next start spawns a second loop next to it.
///
/// Two counters read the loop from outside:
/// - `Arc::strong_count` of `NodeApi::metrics`: the loop's `NodeContext` holds
///   the only other clone, through its `EventSink`;
/// - the alive-task count of the `NodeApi` runtime: `node_loop` is spawned
///   there, while the TCP accept loop is spawned from `serve` on the test
///   runtime and is not counted.
///
/// A completed start calibrates both before the arms run.
#[cfg(test)]
// The printed readings are proof of execution, printed on green too; the
// workspace `print_stdout` lint is lifted for this module only.
#[allow(clippy::print_stdout)]
mod start_drop_orphan_tests;

/// TASK-305: an `async` export does its store work off the async worker. On a
/// current-thread runtime a neighbour task gets no step while a call blocks
/// the only worker, and gets steps while the call awaits a blocking task.
#[cfg(test)]
mod store_off_the_worker_tests;
