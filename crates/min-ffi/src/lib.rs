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
use min_node::prop_peer::{DELIVERY_ASPECT, LXMF_APP_NAME as LXMF_APP, PROPAGATION_ASPECT};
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

mod channels;
mod tls;
pub use channels::{ChannelCursorEntry, HostedChannelInfo, PulledChannelPost};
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

/// SEC-13: read (or, on first install, create on the fly) the per-install
/// salt from `<config_dir>/.identity_salt`. The salt is not a secret; it only protects
/// against a rainbow table when the directory is accessed without install-time access.
fn name_salt(config_dir: &std::path::Path) -> Result<[u8; IDENTITY_NAME_SALT_LEN], FfiError> {
    let salt_path = config_dir.join(IDENTITY_NAME_SALT_FILE);
    if let Some(salt) = read_name_salt(&salt_path)? {
        return Ok(salt);
    }
    // TASK-284: only a salt that does not exist is created, and never over
    // one that appeared meanwhile. Two first creates used to stage through
    // one fixed `.tmp` and rename over each other, so an identity named
    // under the loser's salt could no longer be found. Each now stages a
    // file of its own and links it in; the link fails if a salt is there,
    // and that salt is the one to use.
    use rand::Rng;
    let mut buf = [0u8; IDENTITY_NAME_SALT_LEN];
    rand::rand_core::UnwrapErr(rand::rngs::SysRng).fill_bytes(&mut buf);
    let mut nonce = [0u8; 8];
    rand::rand_core::UnwrapErr(rand::rngs::SysRng).fill_bytes(&mut nonce);
    let staged = config_dir.join(format!(
        "{IDENTITY_NAME_SALT_FILE}.{}.{}",
        std::process::id(),
        hex::encode(nonce)
    ));
    NodeApi::atomic_write_0600(&staged, &buf)?;
    let linked = std::fs::hard_link(&staged, &salt_path);
    let _ = std::fs::remove_file(&staged);
    match linked {
        Ok(()) => Ok(buf),
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => read_name_salt(&salt_path)?
            .ok_or_else(|| FfiError::Io("identity salt vanished after a racing create".into())),
        Err(e) => Err(FfiError::Io(format!("identity salt not created: {e}"))),
    }
}

/// TASK-284: the salt, `None` only if there is none. Any other read error,
/// and a salt of the wrong length, is an error: every identity file is
/// named from the salt, and a fresh one would strand them all with no error.
fn read_name_salt(
    salt_path: &std::path::Path,
) -> Result<Option<[u8; IDENTITY_NAME_SALT_LEN]>, FfiError> {
    match std::fs::read(salt_path) {
        Ok(buf) => <[u8; IDENTITY_NAME_SALT_LEN]>::try_from(buf.as_slice())
            .map(Some)
            .map_err(|_| {
                FfiError::Io(format!(
                    "identity salt is {} bytes, expected {IDENTITY_NAME_SALT_LEN}",
                    buf.len()
                ))
            }),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(FfiError::Io(format!("identity salt unreadable: {e}"))),
    }
}

/// SEC-13: 16-hex-char stem = `hex(sha256(salt || name)[..8])`. 8 bytes
/// = 64 bits of uniqueness, enough for a directory with a few identities
/// (birthday collision resistance ≈ 2³² — irrelevant on a device).
fn hashed_stem(salt: &[u8], name: &str) -> String {
    let mut h = Sha256::new();
    h.update(salt);
    h.update(name.as_bytes());
    let d = h.finalize();
    hex::encode(&d[..IDENTITY_NAME_HASH_BYTES])
}

/// SEC-13: path of the identity file under the hashed stem (after legacy migration).
fn identity_file_path(config_dir: &std::path::Path, name: &str) -> Result<PathBuf, FfiError> {
    validate_identity_name(name)?;
    let salt = name_salt(config_dir)?;
    Ok(config_dir.join(format!("{}.{}", hashed_stem(&salt, name), IDENTITY_EXT)))
}

/// SEC-13: path of the sealed-entropy file (SEED_EXT) under the hashed stem.
fn seed_file_path(config_dir: &std::path::Path, name: &str) -> Result<PathBuf, FfiError> {
    validate_identity_name(name)?;
    let salt = name_salt(config_dir)?;
    Ok(config_dir.join(format!("{}.{}", hashed_stem(&salt, name), SEED_EXT)))
}

/// SEC-13: one-time migration `{name}.identity`/`{name}.seed` → hashed.
/// Atomic rename (one filesystem → one inode); if the new file is absent and
/// the legacy one exists, rename it. Safe when there is no legacy file.
///
/// `FFI-SEC13-NAME-LEAKS-TO-LOG`: only the hashed stem is printed to the log.
/// The earlier field `from = %legacy_id.display()` carried `{name}.{ext}`, i.e. it
/// returned to logcat exactly the human-readable name that SEC-13 existed to remove.
/// The same class is already recognized in `min-node` ("app_data carries the
/// display-name (PII) — we log only its length").
fn migrate_legacy_pair_if_needed(config_dir: &std::path::Path, name: &str) -> Result<(), FfiError> {
    let io = |e: std::io::Error| FfiError::Io(e.to_string());
    let new_id = identity_file_path(config_dir, name)?;
    let new_seed = seed_file_path(config_dir, name)?;
    let legacy_id = config_dir.join(format!("{name}.{IDENTITY_EXT}"));
    let legacy_seed = config_dir.join(format!("{name}.{SEED_EXT}"));
    // The stem is one per pair of files and no longer contains the name; take it
    // from the ready path so the salt file is not read again.
    let stem = new_id
        .file_stem()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_default();
    if !new_id.exists() && legacy_id.exists() {
        std::fs::rename(&legacy_id, &new_id).map_err(io)?;
        tracing::info!(
            stem = %stem,
            ext = IDENTITY_EXT,
            "SEC-13: migrated legacy identity filename → hashed stem"
        );
    }
    if !new_seed.exists() && legacy_seed.exists() {
        std::fs::rename(&legacy_seed, &new_seed).map_err(io)?;
        tracing::info!(
            stem = %stem,
            ext = SEED_EXT,
            "SEC-13: migrated legacy seed filename → hashed stem"
        );
    }
    Ok(())
}

#[derive(Debug, thiserror::Error, uniffi::Error)]
#[uniffi(flat_error)]
pub enum FfiError {
    #[error("identity error: {0}")]
    Identity(String),
    #[error("identity already exists: {0}")]
    AlreadyExists(String),
    #[error("identity not found: {0}")]
    NotFound(String),
    #[error("io error: {0}")]
    Io(String),
    #[error("invalid argument: {0}")]
    InvalidArgument(String),
    #[error("transport error: {0}")]
    Transport(String),
    #[error("store error: {0}")]
    Store(String),
    #[error("node is not running")]
    NotRunning,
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

/// Open an at-rest file sealed under `domain`/`place`. A file the v1 writer
/// left is opened once by the legacy reader and rewritten in place as v2.
fn unseal_file(
    path: &std::path::Path,
    buf: &[u8],
    dek: &[u8; 32],
    domain: &[u8],
    place: &[u8],
) -> Result<Vec<u8>, FfiError> {
    if !at_rest::is_legacy_v1(buf) {
        return Ok(at_rest::unseal(buf, dek, domain, place)?);
    }
    let plain = at_rest::unseal_legacy_v1(buf, dek, domain)?;
    NodeApi::atomic_write_0600(path, &at_rest::seal(&plain, dek, domain, place))?;
    tracing::info!(path = %path.display(), "resealed a v1 at-rest file as v2");
    Ok(plain)
}

impl From<recovery::RecoveryError> for FfiError {
    fn from(err: recovery::RecoveryError) -> Self {
        use recovery::RecoveryError as R;
        match err {
            // Wrong password / corruption — the only "normal" failure of the
            // re-auth. The Kotlin side treats ANY err from `recovery_unwrap_
            // dek` as "wrong password" (gate + throttle, S4).
            R::WrongPassword => FfiError::InvalidArgument("wrong recovery password".into()),
            R::NotRecovery | R::UnsupportedVersion(_) => FfiError::InvalidArgument(err.to_string()),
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

/// The version of the inner-bundle LAYOUT. The outer `MNB1` envelope
/// ([`min_crypto::backup`]) versions the crypto parameters independently.
/// The bundle stores ONLY entropy (not raw keys) ⇒ the identity is re-derived on restore
/// via `min_identity::mnemonic::derive_seeds` — any change to the derivation MUST bump
/// these bytes (format and algorithm are coupled).
///
/// **V1** (legacy, 128-bit entropy): `ver(1) || entropy(16) || dek(32)
/// || name_len(u16 BE) || name || db` — byte-identical to pre-SEC-17 for
/// 12-word identities (regression-safe).
///
/// **V2** (SEC-17 high-security, variable entropy): `ver(2) ||
/// entropy_len(u8) || entropy(N) || dek(32) || name_len(u16 BE) || name
/// || db`. `entropy_len` is validated on decode (16/32 are allowed).
const BACKUP_BUNDLE_VER_V1: u8 = 1;
const BACKUP_BUNDLE_VER_V2: u8 = 2;
/// Floor of the backup-passphrase policy (see `ensure_strong_backup_passphrase`).
/// Mirrored by Kotlin (`BackupPasswordPolicy`) — defense in depth.
const BACKUP_PASS_MIN_LEN: usize = 12;
const BACKUP_PASS_MIN_CLASSES: usize = 2;
/// Length from which the diversity requirement is waived: a phrase of words
/// typed in lowercase only fails the class rule although it is strong.
/// The number comes from a measurement — see `ensure_strong_backup_passphrase`.
const BACKUP_PASS_LEN_WAIVES_CLASSES: usize = 20;
/// Most common password roots (`BACKUP-PASS-NO-DICTIONARY-CHECK`): a
/// passphrase whose letters, lowercased and stripped of digits and symbols,
/// are exactly one of these is a leaked-list word padded up to the floor.
/// Mirrored by Kotlin's `BackupPasswordPolicy.COMMON_ROOTS`; a JVM test
/// compares the two lists. Leetspeak (`Passw0rd`) is not covered.
const BACKUP_PASS_COMMON_ROOTS: &[&str] = &[
    "password",
    "passwd",
    "pass",
    "qwerty",
    "qwertyuiop",
    "asdfgh",
    "asdfghjkl",
    "zxcvbnm",
    "qazwsx",
    "abc",
    "abcdef",
    "admin",
    "administrator",
    "letmein",
    "welcome",
    "iloveyou",
    "monkey",
    "dragon",
    "master",
    "login",
    "secret",
    "sunshine",
    "princess",
    "football",
    "shadow",
    "superman",
    "trustno",
    // Russian words as they are typed on a Latin keyboard: the layout form
    // (`gfhjkm` is `пароль` typed with the Russian layout off; letters only,
    // so `k.,jdm` becomes `kjdm`) and the transliteration. The Cyrillic
    // keyboard rows map onto `qwerty`, `qwertyuiop` and `asdfghjkl` above.
    // No double quotes in comments here: the JVM parity test reads them.
    "gfhjkm",
    "ghbdtn",
    "parol",
    "privet",
    "lyubov",
    "kjdm",
    "solnyshko",
    "cjkysirj",
];
/// Cap on the identity name in the bundle (anti-DoS on decode: the HMAC is already valid,
/// but this is cheap insurance against a surprise allocation on a corrupt-but-valid blob).
const BACKUP_NAME_MAX: usize = 256;
/// V1 header: `ver(1) || entropy(16) || dek(32) || name_len(u16)` = 51.
const BACKUP_BUNDLE_HEAD_V1: usize = 1 + mnemonic::ENTROPY_LEN + 32 + 2;
/// V2 header MIN (without the entropy bytes): `ver(1) || entropy_len(1) || dek(32)
/// || name_len(u16)` = 36; full = 36 + entropy_len.
const BACKUP_BUNDLE_HEAD_V2_MIN: usize = 1 + 1 + 32 + 2;

/// TASK-177: what [`NodeApi::forget_rolled_back_states`] found.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct RolledBackStates {
    /// 1:1 sessions dropped.
    pub pair_sessions: u32,
    /// Group states kept and only counted.
    pub groups: u32,
}

/// One TCP server for [`NodeApi::start_combined`] (several at once).
#[derive(Debug, Clone, uniffi::Record)]
pub struct TcpPeer {
    /// `host:port`.
    pub addr: String,
    /// `id=` from a `min://node?…` link. `Some` makes the server fail-closed:
    /// it joins only after the node answers to that `dest_hash`.
    pub expect_id_hex: Option<String>,
    /// `w=` from the link: the connection goes through that
    /// wrapper profile or not at all — never plain TCP instead.
    #[uniffi(default = None)]
    pub wrapper: Option<String>,
    /// `k=` from the link: SPKI pin of a `t1` node, 64 hex.
    #[uniffi(default = None)]
    pub pin: Option<String>,
    /// `s=` from the link: SNI of a `t1` node.
    #[uniffi(default = None)]
    pub sni: Option<String>,
}

/// Connect one server of [`NodeApi::start_combined`].
///
/// A server that is down, or whose address does not resolve, is skipped
/// (`Ok(None)`) or retried in the background, so it never stops the others
/// (decision of 2026-09-23). The one hard error is a server that answers but
/// is not the node its link names: that stays fail-closed for the whole
/// start, as NET-RENDEZVOUS item 3 requires.
async fn connect_tcp_peer(
    peer: &TcpPeer,
    config: &min_node::config::Config,
) -> Result<Option<min_transport::TcpClientHandle>, FfiError> {
    let ifac = config
        .resolve_ifac()
        .map_err(|e| FfiError::Transport(format!("IFAC: {e}")))?;
    let addr = peer.addr.as_str();
    let wrapper = match peer
        .wrapper
        .as_deref()
        .map(|w| ClientObfs::parse(w)?.with_tls_fields(peer.pin.as_deref(), peer.sni.as_deref()))
        .transpose()
    {
        Ok(wrapper) => wrapper,
        Err(e) => {
            // Fail-closed for this server only: no plain fallback, and the
            // other servers still start.
            tracing::warn!(%addr, error = %e, "TCP server wrapper unusable, skipped");
            return Ok(None);
        }
    };
    if let Some(hex_id) = peer.expect_id_hex.as_deref() {
        let expect = parse_dest_hash(hex_id)?;
        let mut probe =
            match TcpAnnounceClient::connect_obfs(addr, ifac.clone(), wrapper.as_ref()).await {
                Ok(probe) => probe,
                Err(e) => {
                    // Unverifiable while down: not connected this session.
                    tracing::warn!(%addr, error = %e, "verified TCP server unreachable, skipped");
                    return Ok(None);
                }
            };
        let verified =
            resolve_via_path_request_with_retries(&mut probe, expect, NODE_ID_VERIFY_TIMEOUT).await;
        probe.close().await.ok();
        verified.map_err(|e| {
            FfiError::Transport(format!(
                "node not confirmed: dest_hash {} from link did not reply within \
                 {NODE_ID_VERIFY_TIMEOUT:?}: {e}",
                hex::encode(expect)
            ))
        })?;
    }
    match min_transport::connect_supervised_obfs(addr, ifac, wrapper).await {
        Ok(client) => Ok(Some(client)),
        Err(e) => {
            tracing::warn!(%addr, error = %e, "TCP server address unresolved, skipped");
            Ok(None)
        }
    }
}

/// An endpoint hint: "the node with this wrapper key listens at `addr`".
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct EndpointHint {
    /// The `<pub>` of the node's `w=n1.`/`w=t1.`, 64 hex.
    pub node_key_hex: String,
    /// `host:port`; an IPv6 host is bracketed.
    pub addr: String,
}

/// How long [`probe_node`] waits for the wrapper handshake. A node without
/// the key never answers (it holds the socket silently), so this bounds the
/// probe rather than the handshake's own, longer timeout.
const PROBE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);

/// Whether the node at `peer.addr` completes the handshake of
/// `peer.wrapper` — which only the holder of the key in `w` can. Android calls
/// it on an endpoint hint before moving a saved node to the hinted address,
/// so a forged hint costs one failed probe, never the working address. A link
/// without a wrapper cannot be checked and is `false`.
#[uniffi::export(async_runtime = "tokio")]
pub async fn probe_node(peer: TcpPeer) -> bool {
    let Some(wrapper) = peer.wrapper.as_deref() else {
        return false;
    };
    let wrapper = match ClientObfs::parse(wrapper)
        .and_then(|w| w.with_tls_fields(peer.pin.as_deref(), peer.sni.as_deref()))
    {
        Ok(wrapper) => wrapper,
        Err(e) => {
            tracing::warn!(addr = %peer.addr, error = %e, "probe: wrapper unusable");
            return false;
        }
    };
    let connect = TcpAnnounceClient::connect_obfs(&peer.addr, None, Some(&wrapper));
    match tokio::time::timeout(PROBE_TIMEOUT, connect).await {
        Ok(Ok(mut client)) => {
            client.close().await.ok();
            true
        }
        Ok(Err(e)) => {
            tracing::info!(addr = %peer.addr, error = %e, "probe: handshake failed");
            false
        }
        Err(_) => {
            tracing::info!(addr = %peer.addr, "probe: no answer from the node");
            false
        }
    }
}

/// Result of phase 1 ([`backup_import_parse`]) — the decrypted
/// contents BEFORE they are written to disk. It carries sensitive `dek`/`entropy`
/// (unavoidable for two-phase: it closes the brick window between writing the files
/// and storing the DEK in Keystore — the Kotlin side puts `dek` into Keystore BETWEEN
/// parse and apply).
#[derive(Debug, uniffi::Record)]
pub struct BackupContent {
    /// M2: the UI shows dest_hash and waits for confirmation before apply.
    pub identity: IdentityInfo,
    pub name: String,
    /// Device-DEK from the backup. Kotlin MUST write it to Keystore as the
    /// device-DEK BEFORE [`backup_import_apply`] — otherwise messages.db is
    /// unreadable (brick, the same class as the #1 re-wrap invariant).
    pub dek: Vec<u8>,
    /// 16B BIP39 entropy: `.seed` + re-derivation of the identity on apply.
    pub entropy: Vec<u8>,
    /// messages.db verbatim (empty = the store has not been created yet).
    pub db: Vec<u8>,
}

/// TASK-270 NEW-8: an identity name is a directory name; past this many bytes
/// the file system refuses it anyway (NAME_MAX is 255), and well before that
/// the name stops being a name. Below `BACKUP_NAME_MAX`, so every name an
/// identity can carry fits a backup.
pub const MAX_IDENTITY_NAME_BYTES: usize = 128;
const _: () = assert!(MAX_IDENTITY_NAME_BYTES <= BACKUP_NAME_MAX);

fn validate_identity_name(name: &str) -> Result<(), FfiError> {
    // SEC: "."/".." — path traversal (config_dir/../x) bypassing the separator filter.
    if name.is_empty() || name.contains('/') || name.contains('\\') || name == "." || name == ".." {
        return Err(FfiError::InvalidArgument(format!(
            "identity name must be non-empty and not contain path separators: {name:?}"
        )));
    }
    if name.len() > MAX_IDENTITY_NAME_BYTES {
        return Err(FfiError::InvalidArgument(format!(
            "identity name longer than {MAX_IDENTITY_NAME_BYTES} bytes: {}",
            name.len()
        )));
    }
    Ok(())
}

/// Backup-passphrase policy. The threshold was chosen by **measurement**, not by eye.
///
/// In the AND-gate (V2), the scenario the format was changed for is "the file leaked AND
/// the mnemonic is known". Here all the strength rests on the password alone:
/// the attacker pays one Argon2id (`m=19456, t=2, p=1`) per guess.
/// Measured on a desktop: **87 guesses/s per core**; hence the time to brute-force the
/// FLOOR of the policy (the weakest password it lets through):
///
/// | policy floor | 1 core | farm of 10^4 cores |
/// |---|---|---|
/// | ≥10 chars, ≥2 classes | 697 368 years | 70 years |
/// | **≥12 chars, ≥2 classes (taken)** | 10^9 years | **90 379 years** |
/// | ≥14 chars, ≥3 classes (was) | 10^15 years | 10^11 years |
///
/// **Taken: ≥12 characters + ≥2 of 4 classes** — the lower of the two thresholds the
/// user named on 2026-08-18 ("12 or 14"); the aim of relaxing it was
/// memorability.
///
/// **The policy floor is not the main risk, and the measurement showed it.** What people
/// actually type costs far less than its own length:
///
/// | what people type | variants | farm of 10^4 cores |
/// |---|---|---|
/// | "Password123!" — a word + suffix | 10^9 | **10 minutes** |
/// | 3 words from a 10k dictionary | 10^12 | 7 days |
/// | 4 words from a 10k dictionary | 10^16 | 191 years |
///
/// "Password123!" — 11 characters and 3 classes, i.e. the class counter would let it through
/// even under the previous policy. So the diversity rule does not protect; it pushes toward
/// exactly this shape. Hence the hint in the UI
/// asks the user to type WORDS.
///
/// And for the same reason the class requirement is **waived from length 20**: a phrase of
/// four words is typed in lowercase only ("horsebatterystapleclip"), does not satisfy the
/// rule and would be rejected — yet it costs 191 years, against 10 minutes for a password
/// the rule lets through.
/// The threshold 20 is taken from the same table: it cuts out three-word phrases (~16
/// characters, 7 days) and
/// lets four-word ones through. The dictionary estimator (zxcvbn) is NOT pulled in;
/// instead a common word
/// padded with digits or symbols up to the floor is rejected
/// (`BACKUP_PASS_COMMON_ROOTS`).
/// (`BACKUP_PASS_COMMON_ROOTS`).
///
/// The reverse direction (a file and a password but no mnemonic) hits
/// 2^128 and does not depend on this policy.
fn ensure_strong_backup_passphrase(p: &str) -> Result<(), FfiError> {
    let len = p.chars().count();
    let lower = p.chars().any(|c| c.is_lowercase());
    let upper = p.chars().any(|c| c.is_uppercase());
    let digit = p.chars().any(|c| c.is_ascii_digit());
    // A space is a symbol: the UI hint invites spaced words, and Kotlin's
    // `BackupPasswordPolicy` counts it the same way.
    let symbol = p.chars().any(|c| !c.is_alphanumeric());
    let classes = [lower, upper, digit, symbol]
        .into_iter()
        .filter(|present| *present)
        .count();
    let diverse_enough =
        classes >= BACKUP_PASS_MIN_CLASSES || len >= BACKUP_PASS_LEN_WAIVES_CLASSES;
    if len < BACKUP_PASS_MIN_LEN || !diverse_enough {
        return Err(FfiError::InvalidArgument(
            "backup passphrase too weak: need >=12 chars and >=2 of \
             {lowercase, uppercase, digit, symbol}, or >=20 chars"
                .into(),
        ));
    }
    let root: String = p
        .chars()
        .filter(|c| c.is_alphabetic())
        .flat_map(char::to_lowercase)
        .collect();
    if BACKUP_PASS_COMMON_ROOTS.contains(&root.as_str()) {
        return Err(FfiError::InvalidArgument(
            "backup passphrase too weak: a common word padded with digits or symbols".into(),
        ));
    }
    Ok(())
}

/// SEC-17: encode V1 (16-byte entropy) or V2 (32-byte). The 12-word
/// layout is identical to pre-SEC-17 (regression-safe).
fn backup_bundle_encode(
    entropy: &[u8],
    dek: &[u8; 32],
    name: &str,
    db: &[u8],
) -> Result<Vec<u8>, FfiError> {
    let name_b = name.as_bytes();
    // `BACKUP-NAME-LEN-ASYMMETRIC-EXPORT`: the `BACKUP_NAME_MAX` ceiling was in
    // decode ONLY (`:491`, `:535`), while `validate_identity_name` did not check the
    // length at all. 257…65535 produced a bundle that rejected its own import; at
    // 65536, `name_b.len() as u16` was silently truncated and the "name/DB" boundary
    // inside the bundle shifted. For a messenger, where backup is the only path to
    // restoring an identity, this is a silent loss of the account.
    if name_b.len() > BACKUP_NAME_MAX {
        return Err(FfiError::InvalidArgument(format!(
            "backup bundle name too long ({} > {BACKUP_NAME_MAX})",
            name_b.len()
        )));
    }
    match entropy.len() {
        mnemonic::ENTROPY_LEN => {
            let mut out = Vec::with_capacity(BACKUP_BUNDLE_HEAD_V1 + name_b.len() + db.len());
            out.push(BACKUP_BUNDLE_VER_V1);
            out.extend_from_slice(entropy);
            out.extend_from_slice(dek);
            out.extend_from_slice(&(name_b.len() as u16).to_be_bytes());
            out.extend_from_slice(name_b);
            out.extend_from_slice(db);
            Ok(out)
        }
        mnemonic::ENTROPY_LEN_HS => {
            let mut out = Vec::with_capacity(
                BACKUP_BUNDLE_HEAD_V2_MIN + entropy.len() + name_b.len() + db.len(),
            );
            out.push(BACKUP_BUNDLE_VER_V2);
            out.push(entropy.len() as u8);
            out.extend_from_slice(entropy);
            out.extend_from_slice(dek);
            out.extend_from_slice(&(name_b.len() as u16).to_be_bytes());
            out.extend_from_slice(name_b);
            out.extend_from_slice(db);
            Ok(out)
        }
        // PROD-FFI-PANIC: instead of `panic!` (the UniFFI barrier does catch such a panic,
        // but surfaces it as an untyped `InternalException`, not as `FfiError`)
        // we return an error to the caller.
        // The real path (`backup_export`) already validates the length above (:507),
        // so this is defense in depth, not a reachable branch in production.
        other => Err(FfiError::InvalidArgument(format!(
            "backup_bundle_encode: unsupported entropy length {other} (expected 16 or 32)"
        ))),
    }
}

#[derive(Debug)]
struct BundleParts {
    /// SEC-17: variable length (16 for V1, 16/32 for V2).
    entropy: Vec<u8>,
    dek: [u8; 32],
    name: String,
    db: Vec<u8>,
}

fn backup_bundle_decode(buf: &[u8]) -> Result<BundleParts, FfiError> {
    if buf.is_empty() {
        return Err(FfiError::InvalidArgument("backup bundle truncated".into()));
    }
    let ver = buf[0];
    match ver {
        BACKUP_BUNDLE_VER_V1 => backup_bundle_decode_v1(buf),
        BACKUP_BUNDLE_VER_V2 => backup_bundle_decode_v2(buf),
        _ => Err(FfiError::InvalidArgument(format!(
            "unsupported backup bundle version {ver}"
        ))),
    }
}

fn backup_bundle_decode_v1(buf: &[u8]) -> Result<BundleParts, FfiError> {
    if buf.len() < BACKUP_BUNDLE_HEAD_V1 {
        return Err(FfiError::InvalidArgument("backup bundle truncated".into()));
    }
    let entropy = buf[1..1 + mnemonic::ENTROPY_LEN].to_vec();
    let dek_off = 1 + mnemonic::ENTROPY_LEN;
    let mut dek = [0u8; 32];
    dek.copy_from_slice(&buf[dek_off..dek_off + 32]);
    let nl_off = dek_off + 32;
    let name_len = u16::from_be_bytes([buf[nl_off], buf[nl_off + 1]]) as usize;
    if name_len > BACKUP_NAME_MAX {
        return Err(FfiError::InvalidArgument(format!(
            "backup bundle name too long ({name_len} > {BACKUP_NAME_MAX})"
        )));
    }
    let name_end = BACKUP_BUNDLE_HEAD_V1 + name_len;
    if buf.len() < name_end {
        return Err(FfiError::InvalidArgument(
            "backup bundle truncated (name)".into(),
        ));
    }
    let name = String::from_utf8(buf[BACKUP_BUNDLE_HEAD_V1..name_end].to_vec())
        .map_err(|_| FfiError::InvalidArgument("backup bundle name not utf-8".into()))?;
    validate_identity_name(&name)?;
    Ok(BundleParts {
        entropy,
        dek,
        name,
        db: buf[name_end..].to_vec(),
    })
}

fn backup_bundle_decode_v2(buf: &[u8]) -> Result<BundleParts, FfiError> {
    if buf.len() < BACKUP_BUNDLE_HEAD_V2_MIN {
        return Err(FfiError::InvalidArgument("backup bundle truncated".into()));
    }
    let entropy_len = buf[1] as usize;
    if entropy_len != mnemonic::ENTROPY_LEN && entropy_len != mnemonic::ENTROPY_LEN_HS {
        return Err(FfiError::InvalidArgument(format!(
            "backup bundle V2: unsupported entropy_len {entropy_len} (expected 16 or 32)"
        )));
    }
    let head_full = BACKUP_BUNDLE_HEAD_V2_MIN + entropy_len;
    if buf.len() < head_full {
        return Err(FfiError::InvalidArgument(
            "backup bundle truncated (entropy)".into(),
        ));
    }
    let entropy = buf[2..2 + entropy_len].to_vec();
    let dek_off = 2 + entropy_len;
    let mut dek = [0u8; 32];
    dek.copy_from_slice(&buf[dek_off..dek_off + 32]);
    let nl_off = dek_off + 32;
    let name_len = u16::from_be_bytes([buf[nl_off], buf[nl_off + 1]]) as usize;
    if name_len > BACKUP_NAME_MAX {
        return Err(FfiError::InvalidArgument(format!(
            "backup bundle name too long ({name_len} > {BACKUP_NAME_MAX})"
        )));
    }
    let name_end = head_full + name_len;
    if buf.len() < name_end {
        return Err(FfiError::InvalidArgument(
            "backup bundle truncated (name)".into(),
        ));
    }
    let name = String::from_utf8(buf[head_full..name_end].to_vec())
        .map_err(|_| FfiError::InvalidArgument("backup bundle name not utf-8".into()))?;
    validate_identity_name(&name)?;
    Ok(BundleParts {
        entropy,
        dek,
        name,
        db: buf[name_end..].to_vec(),
    })
}

/// IDEXPORT #3 export — build the **AND-gate** backup of identity `name`.
/// `device_dek` (from Keystore on the Kotlin side) unseals `<name>.seed`.
/// Restore requires BOTH the backup passphrase AND the identity's mnemonic: a leaked
/// file is useless without the owner's passphrase. The cost: losing the passphrase kills
/// the copy even with an intact mnemonic (decision of 2026-08-12).
///
/// **Contract:** the node for `name` MUST be stopped (or have T5 `journal_mode=DELETE`
/// applied) — `messages.db` is read as a file, otherwise the WAL tail
/// would not be included (T5 closes this before S4-smoke; S2-unit has no writer).
#[uniffi::export]
pub fn backup_export(
    config_dir: String,
    name: String,
    device_dek: Vec<u8>,
    passphrase: String,
) -> Result<Vec<u8>, FfiError> {
    validate_identity_name(&name)?;
    ensure_strong_backup_passphrase(&passphrase)?;
    // SEC-4-cleanup #2: wrap the FFI-input DEK in Zeroizing — the Vec heap
    // is zeroed on drop (otherwise a plaintext leak at the FFI border).
    let device_dek = Zeroizing::new(device_dek);
    let dek = <[u8; 32]>::try_from(device_dek.as_slice())
        .map_err(|_| FfiError::InvalidArgument("device DEK must be exactly 32 bytes".into()))?;
    let dek = Zeroizing::new(dek);
    let base = PathBuf::from(&config_dir);

    // SEC-13: hashed-stem path + migration of the legacy `{name}.seed`/`.identity`
    // if backup_export runs for the first time after an upgrade.
    migrate_legacy_pair_if_needed(&base, &name)?;
    let seed_path = seed_file_path(&base, &name)?;
    if !seed_path.exists() {
        return Err(FfiError::NotFound(format!(
            "{name}: no sealed seed — backup requires a model-A (mnemonic) identity"
        )));
    }
    let seed_blob = std::fs::read(&seed_path).map_err(|e| FfiError::Io(e.to_string()))?;
    let entropy_v = unseal_file(
        &seed_path,
        &seed_blob,
        &dek,
        MNEMONIC_AT_REST_DOMAIN,
        MNEMONIC_AT_REST_PLACE,
    )?;
    // SEC-17: variable-length entropy (16 for legacy 12-word, 32 for
    // high-security 24-word). backup_bundle_encode picks V1/V2 by length.
    if entropy_v.len() != mnemonic::ENTROPY_LEN && entropy_v.len() != mnemonic::ENTROPY_LEN_HS {
        return Err(FfiError::Identity(format!(
            "sealed entropy bad len {} (expected 16 or 32)",
            entropy_v.len()
        )));
    }

    let db_path = base.join(&name).join("messages.db");
    // SEC: snapshot via VACUUM INTO (respects SQLite locks) — a direct
    // fs::read on a live node could return a torn state mid-transaction
    // (a backup with a broken or incomplete DB).
    let db = if db_path.exists() {
        min_store::db_snapshot_bytes(&db_path, Some(&dek))
            .map_err(|e| FfiError::Io(e.to_string()))?
    } else {
        Vec::new()
    };

    let bundle = backup_bundle_encode(&entropy_v, &dek, &name, &db)?;
    backup::wrap(&bundle, &passphrase, &entropy_v).map_err(FfiError::from)
}

fn phrase_entropy(phrase: &str) -> Result<Vec<u8>, FfiError> {
    mnemonic::phrase_to_entropy(phrase)
        .map(|e| e.to_vec())
        .map_err(|e| FfiError::InvalidArgument(format!("invalid mnemonic: {e}")))
}

/// IDEXPORT #3 restore phase 1 — decrypt the backup WITHOUT writing to disk.
/// Kotlin: show `identity` (M2 fingerprint confirm) → write
/// `dek` to Keystore → [`backup_import_apply`]. Two-phase removes the
/// brick window of the DEK handoff.
#[uniffi::export]
pub fn backup_import_parse(
    blob: Vec<u8>,
    passphrase: String,
    mnemonic: String,
) -> Result<BackupContent, FfiError> {
    let entropy = phrase_entropy(&mnemonic)?;
    let bundle = backup::unwrap(&blob, &passphrase, &entropy)?;
    let parts = backup_bundle_decode(&bundle)?;
    // SEC-17: derive_seeds accepts a slice (16 or 32) — HKDF naturally
    // yields different seeds for different IKM lengths (natural domain separation).
    let (sign_seed, enc_seed) = mnemonic::derive_seeds(&parts.entropy);
    let id = PrivateIdentity::from_seeds(sign_seed, enc_seed);
    Ok(BackupContent {
        identity: build_identity_info(&parts.name, &id, None)?,
        name: parts.name,
        dek: parts.dek.to_vec(),
        entropy: parts.entropy.to_vec(),
        db: parts.db,
    })
}

/// IDEXPORT #3 restore phase 2 — write the restored identity.
/// Call AFTER writing `content.dek` to Keystore. Write order:
/// **db → seed → identity LAST** (the presence of `<name>.identity` is the
/// "restore complete" marker; a crash before it ⇒ next boot = first install,
/// a clean retry of import without the brick-guard deadlock). `force=false` +
/// existing `<name>.identity` → `AlreadyExists` (the replace/add policy is decided
/// in the UI, S3).
#[uniffi::export]
pub fn backup_import_apply(
    config_dir: String,
    content: BackupContent,
    force: bool,
) -> Result<(), FfiError> {
    validate_identity_name(&content.name)?;
    let dek = <[u8; 32]>::try_from(content.dek.as_slice())
        .map_err(|_| FfiError::InvalidArgument("backup DEK must be exactly 32 bytes".into()))?;
    // SEC-17: variable-length entropy (16 for V1 legacy, 32 for V2 HS).
    let entropy_len = content.entropy.len();
    if entropy_len != mnemonic::ENTROPY_LEN && entropy_len != mnemonic::ENTROPY_LEN_HS {
        return Err(FfiError::InvalidArgument(format!(
            "backup entropy must be 16 or 32 bytes (got {entropy_len})"
        )));
    }
    let entropy: &[u8] = &content.entropy;
    let base = PathBuf::from(&config_dir);

    // SEC-13: hashed-stem paths. A legacy file must not exist on the restore path
    // (wipeIdentityFiles deletes all *.identity/*.seed before restore); if
    // one does exist (a crash after decode), migration still runs via the
    // identity_path() semantics. Here — a direct helper (no &self).
    migrate_legacy_pair_if_needed(&base, &content.name)?;
    let id_path = identity_file_path(&base, &content.name)?;
    if id_path.exists() && !force {
        return Err(FfiError::AlreadyExists(id_path.display().to_string()));
    }

    // 1) messages.db verbatim. Empty ⇒ skip (Store::open will create it).
    // The store folder stays under the human-readable name (`<name>/messages.db`) — a leak
    // of the same level as `<name>.identity`, but the Store API (Store::open
    // via store_path) has no SEC-13 in scope of this iteration (carry).
    if !content.db.is_empty() {
        let db_path = base.join(&content.name).join("messages.db");
        NodeApi::atomic_write_0600(&db_path, &content.db)?;
    }
    // 2) seed = entropy under the backup DEK (MNEMONIC_AT_REST_DOMAIN).
    let seed_path = seed_file_path(&base, &content.name)?;
    let seed_blob = at_rest::seal(
        entropy,
        &dek,
        MNEMONIC_AT_REST_DOMAIN,
        MNEMONIC_AT_REST_PLACE,
    );
    NodeApi::atomic_write_0600(&seed_path, &seed_blob)?;
    // 3) identity LAST = commit marker (re-derived from entropy,
    //    model-A; derive_seeds V1/V2 ↔ BACKUP_BUNDLE_VER).
    let (sign_seed, enc_seed) = mnemonic::derive_seeds(entropy);
    let id = PrivateIdentity::from_seeds(sign_seed, enc_seed);
    // SEC-4: private_bytes() = Zeroizing<[u8;64]>; the local binding
    // keeps the Zeroizing wrapper until the end of the statement (zeroed on
    // drop), `&id_priv[..]` coerces to &[u8] for at_rest::seal.
    let id_priv = id.private_bytes();
    let id_blob = at_rest::seal(&id_priv[..], &dek, ID_AT_REST_DOMAIN, ID_AT_REST_PLACE);
    NodeApi::atomic_write_0600(&id_path, &id_blob)?;
    Ok(())
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct IdentityInfo {
    pub name: String,
    pub identity_hash_hex: String,
    pub destination_hash_hex: String,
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

/// SEC-BLE: domain separator for the challenge-response signature.
/// Binds the sig to the min/BLE/v1 context, so that a signature from this channel cannot be
/// replayed as valid in any other protocol where the Ed25519 key of the same identity
/// signs something else (announce, MLS, …).
const BLE_AUTH_SIG_DOMAIN: &[u8] = b"min-ble-auth-v1";

/// Signature payload: `domain || ed_pub(32) || x25519_pub(32) || nonce(32)`.
/// Binds the keys inside, so an attacker cannot move the sig into a scenario with another
/// claimed identity (relay-style). The length is fixed: dom_len + 32+32+nonce_len.
fn ble_auth_sig_payload(ed_pub: &[u8; 32], x25519_pub: &[u8; 32], nonce: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(BLE_AUTH_SIG_DOMAIN.len() + 32 + 32 + nonce.len());
    out.extend_from_slice(BLE_AUTH_SIG_DOMAIN);
    out.extend_from_slice(ed_pub);
    out.extend_from_slice(x25519_pub);
    out.extend_from_slice(nonce);
    out
}

/// SEC-BLE: stateless Ed25519 verify for the challenge-response handshake.
///
/// The central side of the BLE radio passes in here:
/// - `peer_ed25519_pub` (32B) from AUTH_RESPONSE,
/// - `peer_x25519_pub`  (32B) from AUTH_RESPONSE (for the bound payload + sub-check),
/// - `nonce` (32B), which it generated itself and wrote into AUTH_CHALLENGE,
/// - `signature` (64B) from AUTH_RESPONSE.
///
/// Returns `true` if the signature is valid over
/// `BLE_AUTH_SIG_DOMAIN || ed_pub || x25519_pub || nonce` (see
/// [`ble_auth_sig_payload`]).
///
/// **Answers exactly "the peer owns this key pair" and nothing more.**
/// Binding the pair to the declared address is a separate question and a separate call,
/// [`NodeApi::ble_identity_binding`]: it requires the store, and this function is
/// stateless. Earlier this doc promised that Kotlin does the second step via
/// `SHA256(x25519 || ed)[:16]` — **both halves were false** (after `S8c` the hash also includes
/// ML-DSA, and the width is 24), and it was exactly this comment that kept
/// `BLE-AUTH-HASH-PQ-MISMATCH` alive: it looked like a specification.
///
/// `InvalidArgument` errors — if the key/sig/nonce lengths did not match;
/// **a successful return of `false` =** valid input, but a bad signature
/// (= drop the peer on the Kotlin side).
#[uniffi::export]
pub fn identity_verify_ble_auth(
    peer_ed25519_pub: Vec<u8>,
    peer_x25519_pub: Vec<u8>,
    nonce: Vec<u8>,
    signature: Vec<u8>,
) -> Result<bool, FfiError> {
    let ed = <[u8; 32]>::try_from(peer_ed25519_pub.as_slice()).map_err(|_| {
        FfiError::InvalidArgument(format!(
            "peer_ed25519_pub must be 32 bytes (got {})",
            peer_ed25519_pub.len()
        ))
    })?;
    let xk = <[u8; 32]>::try_from(peer_x25519_pub.as_slice()).map_err(|_| {
        FfiError::InvalidArgument(format!(
            "peer_x25519_pub must be 32 bytes (got {})",
            peer_x25519_pub.len()
        ))
    })?;
    if nonce.len() != 32 {
        return Err(FfiError::InvalidArgument(format!(
            "nonce must be 32 bytes (got {})",
            nonce.len()
        )));
    }
    let sig = <[u8; 64]>::try_from(signature.as_slice()).map_err(|_| {
        FfiError::InvalidArgument(format!(
            "signature must be 64 bytes (got {})",
            signature.len()
        ))
    })?;

    // Recover the PublicIdentity from (X25519 || Ed25519) — the only
    // path to Ed25519 verify through the crate API (PublicIdentity::verify
    // builds verify_strict under the hood). Any parse error = invalid input.
    let pub_bytes = min_identity::join_core_public(&xk, &ed);
    let public = PublicIdentity::from_bytes(&pub_bytes)
        .map_err(|e| FfiError::InvalidArgument(format!("invalid public key: {e}")))?;

    let payload = ble_auth_sig_payload(&ed, &xk, &nonce);
    Ok(public.verify(&payload, &sig))
}

/// `BLE-IDENTITY-CHAR-WORLD-READABLE` arm (b): the pub part of the ephemeral pair +
/// signature, returned atomically in one call of [`ble_ephemeral_sign`].
///
/// Atomicity is not style: separate calls (generating the pair separately from
/// signing) would give a DIFFERENT pair on each call under the same nonce, and the sig would
/// stop matching ed_pub/x25519_pub in one message.
#[derive(Debug, Clone, uniffi::Record)]
pub struct BleEphemeralSignature {
    /// 32 bytes of raw Ed25519 verifying key of the one-time pair.
    pub ed_pub: Vec<u8>,
    /// 32 bytes of raw X25519 public key of the one-time pair.
    pub x25519_pub: Vec<u8>,
    /// 64-byte signature over `ble_auth_sig_payload(ed_pub, x25519_pub, nonce)`.
    pub sig: Vec<u8>,
}

/// `BLE-IDENTITY-CHAR-WORLD-READABLE` arm (b): sign the BLE-auth
/// challenge/peer-nonce with a ONE-TIME, ephemeral key pair made for this handshake —
/// instead of the long-lived identity ([`NodeApi::identity_sign_ble_auth`]).
///
/// Stateless: it generates a fresh Ed25519+X25519 pair and signs the same
/// bound payload as the long-lived identity
/// (`BLE_AUTH_SIG_DOMAIN || ed_pub || x25519_pub || nonce`, see
/// [`ble_auth_sig_payload`]), and returns the pub part and the signature — the private
/// key is never stored and is discarded together with the return from the function.
///
/// The stateless form is fit precisely because each side signs
/// EXACTLY once per GATT connection (the peripheral, answering the
/// `AUTH_CHALLENGE`; the central, answering the peer's `peer_nonce`): there is no point in
/// storing the pair between calls, and nothing is left to bind it to the old long-lived
/// identity hash — the binding to the declared address
/// ([`NodeApi::ble_identity_binding`]) on ephemeral keys is identically
/// `UnknownPeer` and is never called on the Kotlin side at all.
#[uniffi::export]
pub fn ble_ephemeral_sign(nonce: Vec<u8>) -> Result<BleEphemeralSignature, FfiError> {
    if nonce.len() != 32 {
        return Err(FfiError::InvalidArgument(format!(
            "nonce must be 32 bytes (got {})",
            nonce.len()
        )));
    }
    let id = PrivateIdentity::generate();
    let pub_id = id.public();
    let ed_pub = pub_id.sign_pub_bytes();
    let x25519_pub = pub_id.encryption_pub_bytes();
    let payload = ble_auth_sig_payload(&ed_pub, &x25519_pub, &nonce);
    let sig = id.sign(&payload);
    Ok(BleEphemeralSignature {
        ed_pub: ed_pub.to_vec(),
        x25519_pub: x25519_pub.to_vec(),
        sig: sig.to_vec(),
    })
}

/// Result of comparing the address declared over BLE with the key pair from `AUTH_RESPONSE`
/// ([`NodeApi::ble_identity_binding`]).
///
/// **There are three outcomes, not two, and this is part of the contract.** A boolean answer
/// would let the caller collapse "nothing to compare against" into "the comparison passed" —
/// exactly the error that gave rise to `BLE-AUTH-HASH-PQ-MISMATCH`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum BleIdentityBinding {
    /// The peer's ML-DSA key is known to us, and `SHA-256(x‖ed‖mldsa)[:ADDRESS_LEN]`
    /// matched the declared address. The peer is who it claims to be.
    Verified,
    /// We have no verified (PQ-bound) identity for this address ⇒ **nothing to compare
    /// against**. Not "ok": the peer stays unverified, with the same rights as an
    /// unknown intro card (a link exists, the path gets written, the bundle closes the identity).
    UnknownPeer,
    /// The peer is known, and the presented key pair does NOT match the address ⇒
    /// substitution of a known peer. The only outcome that obliges tearing the link down.
    Mismatch,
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

/// Status of an outgoing message for history readback. Mirrors the Android
/// `MsgStatus` (Kotlin maps it as it already does for `SendStatus`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum MsgStatus {
    Sending,
    /// `PROP-UPLOAD-DELIVERED-ON-TRANSPORT-PROOF`: the envelope was accepted by the
    /// propagation node FOR STORAGE. Between `Sending` and `Delivered`, and in no case
    /// `Delivered`: the addressee has not received the envelope yet, and the sender has no way
    /// to learn this while offline. Drawing it as a separate mark ("one tick") is a 📱-leftover;
    /// the UI currently shows it as `Sending`.
    StoredOnNode,
    Delivered,
    Failed,
    /// Item 12 ("Favourites"): a note to self. It did not travel over the wire, so
    /// it has NO delivery state — the UI must draw neither ticks nor clocks. A separate value,
    /// not `Delivered`: overwriting someone else's status would be a lie in the data of exactly the
    /// class that items 9 and 10 removed.
    Local,
    /// `SEND-WITHOUT-TRANSPORT-NOT-PERSISTED`: the message was written while transports
    /// are disabled and sits in the queue until they are enabled. Not `Sending`: nothing
    /// is going anywhere and there is nothing to fly over — the node is not running. Not
    /// `Failed`: the mail is alive and will go out by itself as soon as
    /// any transport is up.
    AwaitingTransport,
    /// `OFFLINE-WAIT-NOT-DURABLE`: the addressee is unreachable and there is no one to hand
    /// the mail to — neither a pre-key nor a propagation node. A mirror of the live
    /// [`SendStatus::WaitingForPeer`], but restored from the DB rather than from an event.
    ///
    /// It was introduced because until now this state existed ONLY in the live event:
    /// the chat history is assembled from `outbox`, where a waiting row is
    /// indistinguishable from one being sent (both `in_flight`), and after a restart the bubble
    /// showed "sending" for the whole remainder of the backoff — up to an hour.
    ///
    /// It is derived from the PAIR (status is not terminal AND `waiting_peer_since_ms`
    /// is set), not from a single mark: a delivered row is entitled to carry the mark with it, and
    /// reading a single column would give a wrong answer for it.
    WaitingForPeer,
}

/// F5-group-history-ffi: one row of group history from `group_inbox`
/// (incoming MLS app-msg + outgoing SendGroupMessage in one table,
/// `mine` discriminator). Android maps it to `GroupChatMsg` (mine→right,
/// !mine→left). Sender = LXMF dest_hash of the sender (16B hex).
#[derive(Debug, Clone, uniffi::Record)]
pub struct GroupHistoryItem {
    pub group_id_hex: String,
    pub sender_hex: String,
    /// `true` = own outgoing (after a successful SendGroupMessage);
    /// `false` = incoming (decrypt from mls_app_msg).
    pub mine: bool,
    /// UTF-8 plaintext of the message (the same one emitted in
    /// `NodeEvent::GroupMessageReceived.plaintext`).
    pub text: String,
    pub ts_ms: i64,
    /// `GROUP-CHANNEL-SEND-WITHOUT-TRANSPORT-LOST`: `true` ⇒ the message was written
    /// while transports were off and has not yet gone out to the network. The UI must
    /// distinguish it from the sent ones: the bubble stands in the chat, but "delivered"
    /// would lie about it.
    pub pending: bool,
}

/// One row of chat history (inbox or outbox) from the on-device `messages.db`.
/// Android groups by `peer_hash_hex` and restores the chats on startup.
#[derive(Debug, Clone, uniffi::Record)]
pub struct HistoryItem {
    /// outbox.dest_hash / inbox.from_hash, hex (LXMF dest = `ADDRESS_LEN`
    /// = 24 bytes ⇒ 48 characters).
    pub peer_hash_hex: String,
    /// true = sent (outbox), false = received (inbox).
    pub mine: bool,
    pub text: String,
    pub title: Option<String>,
    pub timestamp_ms: i64,
    /// Meaningful only when `mine=true`; for inbox = `Delivered` (placeholder).
    pub status: MsgStatus,
    pub send_id: Option<String>,
    /// Inbox is always verified (only verified rows get inserted, handlers.rs).
    pub verified: bool,
    pub read: bool,
    /// MSGR-REPLY-persist (v7): snapshot of the quote this message replies to.
    /// `None` = not a reply. Wire/store byte-symmetric with
    /// `NodeEvent::LxmfReceived.reply_quote` (live-rx) — Android maps it
    /// uniformly into `ChatMsg.replyQuote`.
    pub reply_quote: Option<String>,
    /// MSGR-READ (v8): wall-clock moment the incoming read receipt was applied
    /// (`outbox.read_at_ms`). `Some` ⇒ the UI draws ✓✓ blue. `None` ⇒
    /// unread. Inbox rows are always `None` (Min treats incoming messages
    /// as read when the chat is first opened locally, without a standard
    /// `inbox.read` column in HistoryItem).
    pub read_at_ms: Option<i64>,
    /// MSGR-REACT (v9): sender-set LXMF wire timestamp (seconds, f64) —
    /// the row identifier for wire reactions. The UI passes it to `send_reaction`
    /// as `target_ts_f64`. `None` = legacy/pre-v8 row (cannot
    /// react). Identical on both sides (see MSGR-READ S2).
    pub lxmf_timestamp_f64: Option<f64>,
    /// MSGR-REACT (v9): emoji of the reaction of the CURRENT device (mine). `None`
    /// if I did not react or removed it. The UI draws a chip under the bubble.
    pub reaction_mine_emoji: Option<String>,
    /// MSGR-REACT (v9): emoji of the peer's reaction. `None` if the peer did not
    /// react or removed it. The UI draws a chip under the bubble.
    pub reaction_theirs_emoji: Option<String>,
    /// MSGR-EDITDEL (v12): new text after the edit (UTF-8). The UI replaces
    /// `text` in the Bubble and draws an "(edited)" label. `None` = not edited.
    pub edit_content: Option<String>,
    pub edit_at_ms: Option<i64>,
    /// MSGR-EDITDEL (v12): `Some(ts)` ⇒ deleted, the UI shows a placeholder.
    pub deleted_at_ms: Option<i64>,
    /// MSGR-ATTACH persist (v17): format tag ("png"/"jpg"). `ChatMsg.imageType`.
    /// Presence ⇒ the row has an image (bytes are loaded lazily — see below).
    pub image_type: Option<String>,
    /// MSGR-FILE persist (v17): attachment file name (UTF-8 lossy). `ChatMsg.fileName`.
    pub file_name: Option<String>,
    /// PROD-ANDROID-ATTACH-RAM: image size in bytes (without reading the blob).
    /// `history()` NO LONGER carries the bytes themselves (OOM on ≤500 rows) — the UI
    /// draws a placeholder by `image_type`/`image_size` and loads the bytes lazily via
    /// [`NodeApi::attachment_for`]. `None` = no image.
    pub image_size: Option<u32>,
    /// PROD-ANDROID-ATTACH-RAM: file size in bytes. See `image_size`.
    pub file_size: Option<u32>,
}

/// MSGR-SEARCH: one match of the global search over message bodies. Android
/// groups/pages by `peer_hash_hex` and opens the chat on tap; `text` is the
/// decrypted body of the matched message for the preview.
#[derive(Debug, Clone, uniffi::Record)]
pub struct SearchHit {
    /// inbox.from_hash / outbox.dest_hash, hex (the chat key, like `HistoryItem`).
    pub peer_hash_hex: String,
    /// true = mine (outbox), false = incoming (inbox).
    pub mine: bool,
    /// Decrypted body of the matched message (UTF-8 lossy) — for the preview.
    pub text: String,
    /// received_at_ms / created_at_ms — the UI sorts and shows the time.
    pub timestamp_ms: i64,
    /// Row identifier in the chat (`MSGR-READ/REACT`) for navigating to the
    /// specific message. `None` = legacy row without a wire ts.
    pub lxmf_timestamp_f64: Option<f64>,
}

/// PROD-ANDROID-ATTACH-RAM: lazily loaded attachment bytes of one row
/// (`NodeApi::attachment_for`). An image OR a file (one at a time per UX).
#[derive(Debug, Clone, uniffi::Record)]
pub struct AttachmentBlob {
    pub image_bytes: Option<Vec<u8>>,
    pub image_type: Option<String>,
    pub file_name: Option<String>,
    pub file_bytes: Option<Vec<u8>>,
}

/// `min_store::outbox::Status` → FFI `MsgStatus`. delivered_packet and
/// delivered_lxmf collapse into Delivered (as the live receipt in NodeViewModel).
///
/// `OFFLINE-WAIT-NOT-DURABLE`: takes a PAIR, not a single status. "Waiting for the addressee"
/// is not recorded in `outbox.status` and cannot be; the row is honestly
/// `in_flight`/`pending`; the `waiting_peer_since_ms` mark distinguishes it.
/// The pair is required in both directions: without the status, a delivered row with a
/// leftover mark would claim waiting; without the mark, a waiting row is indistinguishable
/// from one being sent — that is, exactly the original defect.
fn map_status(s: min_store::outbox::Status, waiting_peer_since_ms: Option<i64>) -> MsgStatus {
    use min_store::outbox::Status;
    match s {
        Status::Pending | Status::InFlight if waiting_peer_since_ms.is_some() => {
            MsgStatus::WaitingForPeer
        }
        Status::Pending | Status::InFlight => MsgStatus::Sending,
        Status::DeliveredPacket | Status::DeliveredLxmf => MsgStatus::Delivered,
        Status::StoredOnNode => MsgStatus::StoredOnNode,
        Status::Dead => MsgStatus::Failed,
        Status::Local => MsgStatus::Local,
        Status::AwaitingTransport => MsgStatus::AwaitingTransport,
    }
}

/// `SEND-WITHOUT-TRANSPORT-NOT-PERSISTED`: take off hold the messages
/// written while transports were off and put them into the command queue of the
/// starting node.
///
/// **Why as a command, not a send from here.** The decision of which path the
/// message takes is made by the `node_loop` dispatcher: 1-1 (`channel_id_hex == None`)
/// goes via secure MLS and **has no** opportunistic fallback (PQ-BODY-1 P1b);
/// a channel post takes the old path. A copy of this decision here would diverge from the
/// original at the next edit; the first version of this fix did exactly that and
/// sent 1-1 past secure routing — the message went out over the air and the addressee
/// did not see it.
///
/// **Why DELETE before `try_send`.** The `send_id` index is unique; the send path
/// will create its own row under the same identifier, and a leftover record would
/// hit a constraint — the message would silently not be saved. The reverse order would cost a
/// duplicate in every message's feed.
///
/// `AWAITING-TRANSPORT-DRAIN-CAP-64`: moved into `min_node::node_loop`
/// (`min-node/src/node.rs::drain_awaiting_transport_at_startup`) — the node itself
/// owns `store` and the dispatcher, the processing goes directly through `handle_command`
/// inside `min-node`, bypassing the command channel, and the `COMMANDS_BUFFER` limit
/// (64 rows) no longer applies. This paragraph is a tombstone for the function removed from here:
/// `drain_awaiting_transport`: a search by its name leads here, to the new location.
///
/// `GROUP-CHANNEL-SEND-WITHOUT-TRANSPORT-LOST`: hand the node the messages of
/// MLS groups written while transports were off.
///
/// The row is not deleted, only loses its marker — as with roster posts.
/// Deletion was tempting (the node writes its own history row on send,
/// `group_inbox_insert` with `mine = 1`, and two identical ones would be a bug), but
/// **the measurement of 2026-09-03 rejected it**: before this write the node has four early
/// exits, one of which is `no known members yet (pending invites)`, that is, a
/// "one-member group", the v1 slice named. On that scene deletion gave
/// `group_history` = 0 rows instead of 1: exactly the loss the row was created to prevent.
///
/// `GROUP-HISTORY-DOUBLE-ROW-ON-DRAINED-POST`: the marker is NOT taken off
/// here. The node's `SendGroupMessage` arm does it, and the fact that a marker
/// was there is how it knows to skip its own history row. Cleared here on
/// enqueue, it was gone before the node looked: measured 2026-09-13 on a 2-node
/// scene with an accepted member (`drained_group_post_with_an_accepted_member_
/// is_one_history_row`), `group_history` held 2 rows for the drained post.
///
/// On a full command channel nothing reaches the node, so the marker stays and
/// the post waits for the next start — as before.
fn drain_pending_group_messages(store: &min_store::Store, commands_tx: &mpsc::Sender<CoreCommand>) {
    let entries = match store.group_inbox_list_pending(COMMANDS_BUFFER as i64) {
        Ok(e) if !e.is_empty() => e,
        Ok(_) => return,
        Err(e) => {
            tracing::warn!(error = %e, "failed to read pending group messages");
            return;
        }
    };
    let total = entries.len();
    let mut sent = 0usize;
    for entry in entries {
        let Some(send_id) = entry.pending_send_id.clone() else {
            // The query selects by `pending_send_id IS NOT NULL`, so this cannot be reached;
            // staying silent is still wrong — the row would be stuck forever.
            tracing::warn!(
                group_inbox_id = entry.id,
                "pending group row without identifier — skipped"
            );
            continue;
        };
        let cmd = CoreCommand::SendGroupMessage {
            send_id,
            group_id: entry.group_id,
            plaintext: entry.plaintext,
        };
        if commands_tx.try_send(cmd).is_err() {
            // The row is not cleared — it goes out on the node's next start.
            tracing::warn!(
                sent,
                total,
                "command queue full: remainder of pending group messages waits further"
            );
            break;
        }
        sent += 1;
    }
    tracing::info!(sent, total, "pending group messages parsed");
}

/// `GROUP-CHANNEL-SEND-WITHOUT-TRANSPORT-LOST`: broadcast the posts of channels and
/// roster groups written while transports were off.
///
/// The commands are built by [`build_roster_post_commands`] — the same instance of the
/// "whose branch" decision used by [`NodeApi::roster_post`]. The `send_id`s of the copies
/// are new: only the member list at the moment the network returns knows how many there
/// will be, and that cannot be known in advance.
///
/// The mark is cleared with an `UPDATE`, not by deleting the row: the node does not write
/// its own copy of the roster post (`roster_post_insert` is called only for an incoming post),
/// and deletion would erase the only instance of what was written.
///
/// The mark is also cleared when there is no one to send to (a roster of a single owner):
/// that is exactly the outcome the online `roster_post` returns as `Ok` with an empty
/// fan-out. Leaving the post waiting would mean showing "waiting for the network" until the
/// first member.
fn drain_pending_roster_posts(
    store: &min_store::Store,
    me: &PrivateIdentity,
    commands_tx: &mpsc::Sender<CoreCommand>,
) {
    let rows = match store.roster_posts_list_pending(COMMANDS_BUFFER) {
        Ok(r) if !r.is_empty() => r,
        Ok(_) => return,
        Err(e) => {
            tracing::warn!(error = %e, "failed to read pending roster posts");
            return;
        }
    };
    let total = rows.len();
    let mut sent = 0usize;
    for row in rows {
        let Some(marker) = row.pending_send_id.clone() else {
            tracing::warn!(
                roster_post_id = row.id,
                "pending post without identifier — skipped"
            );
            continue;
        };
        let roster_row = match store.roster_get(&row.roster_id) {
            Ok(Some(r)) => r,
            Ok(None) => {
                tracing::warn!(marker, "roster of pending post disappeared — skipped");
                continue;
            }
            Err(e) => {
                tracing::warn!(error = %e, marker, "roster of pending post unreadable");
                continue;
            }
        };
        let roster_id_hex = hex::encode(row.roster_id);
        let content = String::from_utf8_lossy(&row.content).into_owned();
        let copies = match build_roster_post_commands(
            store,
            me,
            &roster_row,
            &row.roster_id,
            &roster_id_hex,
            &content,
        ) {
            Ok(c) => c,
            Err(e) => {
                tracing::warn!(error = %e, marker, "failed to build copies of the pending post");
                continue;
            }
        };
        let wanted = copies.len();
        let mut enqueued = 0usize;
        for copy in copies {
            if commands_tx.try_send(copy.cmd).is_err() {
                break;
            }
            enqueued += 1;
        }
        if enqueued == 0 && wanted > 0 {
            // No copy was enqueued — the post stays waiting as a whole.
            tracing::warn!(
                sent,
                total,
                "command queue full: remainder of pending posts waits further"
            );
            break;
        }
        if enqueued < wanted {
            // Partial success is kept as success, the way
            // `roster_post` does it (HUNT-C5): re-sending to ALL would give duplicates
            // to those who already received their copy.
            tracing::warn!(
                enqueued,
                wanted,
                "some copies of the pending post were not queued in the command queue"
            );
        }
        match store.roster_post_clear_pending(&marker) {
            Ok(true) => {}
            Ok(false) => tracing::warn!(
                marker,
                "pending post disappeared before the mark was cleared"
            ),
            Err(e) => tracing::warn!(error = %e, marker, "failed to clear the mark on the post"),
        }
        sent += 1;
    }
    tracing::info!(sent, total, "pending roster posts parsed");
}

/// One ready copy of a roster post: the command plus what the sender needs to know about it
/// (the identifier for the receipt and the addressee for "not delivered to whom").
struct RosterPostCopy {
    send_id: String,
    /// LXMF dest-hash of this copy's recipient — the UI resolves the name by it when
    /// the copy was not enqueued to the command channel.
    dest_hash: [u8; ADDRESS_LEN],
    cmd: CoreCommand,
}

/// Whether I am the owner of this roster. The role is stored locally but is checked against the
/// row's `owner_identity`: `my_role` alone is not enough if the roster was rewritten.
fn roster_am_owner(row: &min_store::roster::RosterRow, priv_id: &PrivateIdentity) -> bool {
    row.my_role == RosterRole::Owner && row.owner_identity == priv_id.public_hybrid_bytes()
}

/// Commands for one publication to the roster: for the owner — one copy to each
/// member except itself (`rel_from = None`, the owner is the author); for a
/// member — one copy to the owner with `rel_from = its own Ed25519`, which the
/// owner then relays to the others (`prepare_relay_packets`, G-S1).
/// An empty result ⇒ there is no one to deliver to: the roster consists of one owner.
///
/// Extracted from [`NodeApi::roster_post`] for the sake of ONE instance of the decision "whose
/// branch". `GROUP-CHANNEL-SEND-WITHOUT-TRANSPORT-LOST`: the same commands are built by the
/// startup drain for posts written without transport, and a second copy of this decision would
/// diverge from the first at the next edit — exactly how the first version of
/// `drain_awaiting_transport` sent 1-1 past secure routing.
///
/// G-S1: `rel_from` — the 32B Ed25519 verifying key of the member (exactly 64 hex).
/// The owner's hybrid bytes do NOT fit here: `parse_rel_from_slice` would reject them
/// by length, and the attribution would be lost silently.
fn build_roster_post_commands(
    store: &min_store::Store,
    priv_id: &PrivateIdentity,
    row: &min_store::roster::RosterRow,
    rid: &[u8; 16],
    roster_id_hex: &str,
    content: &str,
) -> Result<Vec<RosterPostCopy>, FfiError> {
    let aspect_refs: Vec<&str> = LXMF_ASPECTS.to_vec();
    let make =
        |recipient: &[u8], rel_from_hex: Option<String>| -> Result<RosterPostCopy, FfiError> {
            let pub_id = PublicIdentity::from_hybrid_bytes(recipient)
                .map_err(|e| FfiError::Identity(format!("roster recipient identity: {e}")))?;
            let dest = Destination::single_input(&pub_id, LXMF_APP, &aspect_refs)
                .map_err(|e| FfiError::Identity(format!("dest: {e}")))?;
            let send_id = generate_send_id();
            Ok(RosterPostCopy {
                send_id: send_id.clone(),
                dest_hash: dest.hash,
                cmd: CoreCommand::SendLxmf {
                    send_id,
                    recipient_hash: dest.hash,
                    title: Vec::new(),
                    content: content.as_bytes().to_vec(),
                    ttl_secs: None,
                    reply_quote: None,
                    image: None,
                    files: Vec::new(),
                    channel_id_hex: Some(roster_id_hex.to_string()),
                    rel_from_hex,
                },
            })
        };
    if roster_am_owner(row, priv_id) {
        let owner_id = priv_id.public_hybrid_bytes();
        let members = store
            .roster_list_members(rid)
            .map_err(|e| FfiError::Store(e.to_string()))?;
        members
            .into_iter()
            .filter(|m| m.member_identity != owner_id)
            .map(|m| make(&m.member_identity, None))
            .collect()
    } else {
        let my_id_hex = hex::encode(priv_id.public().sign_pub_bytes());
        Ok(vec![make(&row.owner_identity, Some(my_id_hex))?])
    }
}

/// Side of the Link session. Right now the node emits only Responder
/// (initiator-side keepalive is not wired).
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum LinkRole {
    Initiator,
    Responder,
}

impl From<CoreLinkRole> for LinkRole {
    fn from(r: CoreLinkRole) -> Self {
        match r {
            CoreLinkRole::Initiator => LinkRole::Initiator,
            CoreLinkRole::Responder => LinkRole::Responder,
        }
    }
}

/// FFI mirror of `min_packet::ProofKind`. `Packet` — Layer-3 receipt (the node received
/// and decrypted), `Lxmf` — application level (the LXMF parser + verify passed).
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum FfiProofKind {
    Packet,
    Lxmf,
}

impl From<CoreProofKind> for FfiProofKind {
    fn from(k: CoreProofKind) -> Self {
        match k {
            CoreProofKind::Packet => FfiProofKind::Packet,
            CoreProofKind::Lxmf => FfiProofKind::Lxmf,
        }
    }
}

/// FFI mirror of `min_node::SendStatus`. `Delivered` arrives twice —
/// separately for the Packet and Lxmf PROOF. The caller may ignore the Packet variant
/// if it is interested only in the final application ack.
#[derive(Debug, Clone, uniffi::Enum)]
pub enum SendStatus {
    Queued,
    Resolving,
    Sending,
    /// The envelope was accepted by the propagation node for storage (its application verdict,
    /// NOT a transport proof). A terminal status of the offline path: no further
    /// event for this row will come: no one tells the sender about the hand-over
    /// to the addressee.
    StoredOnNode,
    /// `PREKEY-NO-USER-SURFACE`: the direct path did not come together, the offline leg did not
    /// come together either — the mail waits for the addressee to return.
    /// Not an error and not an end:
    /// the row lives in the queue until `queue_ttl_secs` (7 days) and goes out by itself.
    /// The UI must distinguish this from `Sending`: previously both looked like hours "in
    /// transit", and the user saw no difference between "sending right now" and
    /// "waiting a week".
    WaitingForPeer,
    Delivered {
        kind: FfiProofKind,
    },
    Failed {
        reason: String,
    },
}

impl From<CoreSendStatus> for SendStatus {
    fn from(s: CoreSendStatus) -> Self {
        match s {
            CoreSendStatus::Queued => SendStatus::Queued,
            CoreSendStatus::Resolving => SendStatus::Resolving,
            CoreSendStatus::Sending => SendStatus::Sending,
            CoreSendStatus::StoredOnNode => SendStatus::StoredOnNode,
            CoreSendStatus::WaitingForPeer => SendStatus::WaitingForPeer,
            CoreSendStatus::Delivered { kind } => SendStatus::Delivered { kind: kind.into() },
            CoreSendStatus::Failed { reason } => SendStatus::Failed { reason },
        }
    }
}

/// MSGR-ATTACH/FILE R4b: one attachment for FFI/Kotlin. For an image,
/// `name` = type ("png"/"jpg"/"webp"); for a file, `name` = file name.
/// `bytes` — raw content (Kotlin `ByteArray`).
#[derive(Debug, Clone, uniffi::Record)]
pub struct Attachment {
    pub name: String,
    pub bytes: Vec<u8>,
}

/// Step 6 S3: outbound BLE chunk FROM the core TO the Kotlin radio. Kotlin
/// long-polls `recv_ble_outbound` and writes `chunk` to the peer `to`
/// (identity hash of width `ADDRESS_LEN` = 24 bytes, D2) over GATT.
#[derive(Debug, Clone, uniffi::Record)]
pub struct BleOutboundChunk {
    pub to: Vec<u8>,
    pub chunk: Vec<u8>,
}

// ──────────────── ROSTER R-S3: FFI-shapes (MSGR-CHANNEL/GROUP) ────────────────

/// Mirror of `min_store::roster::RosterPolicy` for UniFFI.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum FfiRosterPolicy {
    Group,
}

/// Mirror of `min_store::roster::RosterRole` for UniFFI.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum FfiRosterRole {
    Owner,
    Admin,
    Member,
}

/// Return value of `roster_create` — the id and the invite blob, so the caller has right away
/// something to hand to QR share, without a separate `roster_share` call).
#[derive(Debug, Clone, uniffi::Record)]
pub struct RosterCreatedInfo {
    pub roster_id_hex: String,
    pub invite_bytes: Vec<u8>,
}

/// Roster record for FFI/UI.
#[derive(Debug, Clone, uniffi::Record)]
pub struct RosterInfo {
    pub roster_id_hex: String,
    /// Hex hybrid identity of the owner: [`min_identity::HYBRID_PUBLIC_LEN`] bytes
    /// (X25519 ‖ Ed25519 ‖ ML-DSA-65 pub) = 4032 characters. Key material,
    /// **not an address** — you cannot address the owner with it, see
    /// [`RosterInfo::owner_dest_hash_hex`].
    pub owner_identity_hex: String,
    /// ROSTER-DESTHASH: the owner's LXMF delivery dest ([`ADDRESS_LEN`] bytes,
    /// hex) — the **address** that `send_roster_leave` goes to. Computed by Rust
    /// ([`lxmf_dest_hash_hex`]); the UI takes it ready-made and recomputes nothing.
    pub owner_dest_hash_hex: String,
    pub name: String,
    pub policy: FfiRosterPolicy,
    pub my_role: FfiRosterRole,
    pub created_at_ms: i64,
    pub joined_at_ms: i64,
}

/// Roster member record.
#[derive(Debug, Clone, uniffi::Record)]
pub struct RosterMemberInfo {
    /// Hex hybrid identity of the member: [`min_identity::HYBRID_PUBLIC_LEN`] bytes
    /// = 4032 characters. Key material, **not an address**; for addressing there is
    /// [`RosterMemberInfo::member_dest_hash_hex`].
    pub member_identity_hex: String,
    /// ROSTER-DESTHASH: the member's LXMF delivery dest ([`ADDRESS_LEN`] bytes,
    /// hex) — the **address** that `send_roster_remove` goes to. Computed by Rust
    /// ([`lxmf_dest_hash_hex`]); the UI takes it ready-made and recomputes nothing.
    pub member_dest_hash_hex: String,
    pub role: FfiRosterRole,
    pub added_at_ms: i64,
}

/// HUNT-C5: result of the owner fan-out of [`NodeApi::roster_post`].
///
/// `send_ids` — one per send successfully enqueued (the caller
/// correlates with `SendReceipt`). `skipped_members` — **LXMF dest_hash** (hex,
/// 48 characters = `ADDRESS_LEN` 24 bytes) of the members the fan-out did NOT reach because
/// the command buffer was full (`try_send` Full): the post did not reach them, and
/// there is no retry ⇒
/// the UI resolves the name by dest_hash and shows "who did not get it"
/// (`HUNT-C5-residual`). Empty = delivered to everyone. A member-side post (non-owner)
/// always gives an empty `skipped_members` (a single send to the owner; there is no partial
/// fan-out there).
#[derive(Debug, Clone, uniffi::Record)]
pub struct RosterPostOutcome {
    pub send_ids: Vec<String>,
    pub skipped_members: Vec<String>,
}

/// GROUP-ROLES S7: one `(member, role)` pair in [`NodeEvent::GroupRolesSnapshot`].
/// `dest_hash_hex` — the member's LXMF dest-hash (hex, lowercase); `role` —
/// the stable wire byte `Role::to_u8` (0=Owner/1=Admin/2=Member).
#[derive(Debug, Clone, uniffi::Record)]
pub struct GroupMemberRole {
    pub dest_hash_hex: String,
    pub role: u8,
}

/// R-S4: one persisted channel post (history hydrate for UI-4).
#[derive(Debug, Clone, uniffi::Record)]
pub struct ChannelPostInfo {
    pub roster_id_hex: String,
    pub source_hash_hex: String,
    pub content: String,
    pub lxmf_timestamp_f64: f64,
    pub received_at_ms: i64,
    /// `GROUP-CHANNEL-SEND-WITHOUT-TRANSPORT-LOST`: `true` ⇒ the post was written while
    /// transports were off and has not yet been broadcast. See [`GroupHistoryItem::pending`].
    pub pending: bool,
}

/// `CHANNEL-S4`: a channel this node found — heard, read from a
/// propagation node's catalog, or introduced by a link.
#[derive(Debug, Clone, uniffi::Record)]
pub struct DiscoveredChannelInfo {
    pub channel_hex: String,
    /// `true` for a private channel. Authoritative only with `has_card`: an
    /// introduced channel is recorded before its card arrives.
    pub is_private: bool,
    pub card_hash_hex: String,
    /// Empty until an announce or the card names the channel.
    pub name: String,
    /// A person handed the channel over (a link or QR).
    pub introduced: bool,
    pub heard_at_ms: i64,
    /// The card of `card_hash_hex` is fetched and verified.
    pub has_card: bool,
    /// `lxmf.delivery` address of the owner the card binds, to match against
    /// contacts; `None` for a channel on its own key.
    pub owner_lxmf_hex: Option<String>,
}

/// FFI-level event. An analogue of `min_node::NodeEvent` with UTF-8 lossy
/// decoded strings instead of `Vec<u8>` (Kotlin works with `String` more pleasantly).
#[derive(Debug, Clone, uniffi::Enum)]
pub enum NodeEvent {
    AnnounceReceived {
        destination_hash_hex: String,
        /// ANNOUNCE-A5: `null` until the peer's PQ bundle is fetched — the slim card
        /// carries no ML-DSA key, and without it the address cannot be recomputed.
        /// The contact is identified by `destination_hash_hex`, which is always present.
        identity_hash_hex: Option<String>,
        /// RNS `app_data` reference, usually the node's display name.
        /// MSGR-PROFILE: the peer's decoded display name (from profile-v1
        /// app_data or the legacy plain-name fallback). Kotlin puts it in
        /// `ContactStore.cachedName`.
        app_data: String,
        /// MSGR-PROFILE: the peer's status from the announce (profile-v1). Empty if
        /// the peer set no status or sent a legacy plain-name announce.
        /// Kotlin puts it in `ContactStore.cachedStatus`.
        status_text: String,
        /// A wrapped node's current address, if its announce
        /// named one. Android probes it ([`probe_node`]) before rewriting the
        /// saved link of the node with that key.
        endpoint: Option<EndpointHint>,
    },
    LxmfReceived {
        source_hash_hex: String,
        timestamp_unix: f64,
        title: String,
        content: String,
        verified: bool,
        /// MSGR-REPLY R2: quote snippet (`None` = an ordinary message).
        reply_quote: Option<String>,
        /// MSGR-ATTACH R4b: image (`name`=type). `None` means none.
        image: Option<Attachment>,
        /// MSGR-FILE R4b: file attachments (`name`=file name).
        files: Vec<Attachment>,
        /// MSGR-ATTACH-progress receiver-bar: `Some(rhash_hex)` ⇒ the message
        /// arrived via Resource-over-Link (a large attachment). Android
        /// saves it into `ChatMsg.rhashHex` and matches it against
        /// `ResourceReceiveProgress.rhash_hex` to draw the progress bar.
        resource_rhash_hex: Option<String>,
        /// UX-D-3: the packet travelled through relays (transport hops > 0).
        /// Android draws a "↔↔" icon on the bubble.
        via_relay: bool,
    },
    PeerConnected {
        addr: String,
    },
    PeerDisconnected {
        addr: String,
    },
    /// Link session established. Right now it is always `role=Responder` (initiator-side
    /// keepalive is not wired — a known Phase 2 limit, Task #31).
    LinkEstablished {
        link_id_hex: String,
        role: LinkRole,
    },
    /// G7: the initiator identified itself via a LINK_IDENTIFY proof. UI/app may
    /// lock the TOFU binding (carry — UI consumer not wired).
    LinkIdentified {
        link_id_hex: String,
        /// X25519_pub(32) ‖ Ed25519_pub(32) — 128 hex chars.
        pubkey64_hex: String,
    },
    /// Progress/result of an outgoing LXMF (Stage-4 Phase 3a). `send_id` ↔
    /// the row returned from `send_lxmf()`.
    SendReceipt {
        send_id: String,
        status: SendStatus,
    },
    /// A-S4c2: PQXDH→MLS secure session with the peer established. The UI raises the
    /// shield (A-S4d). `dest_hex` = the peer's LXMF dest in hex.
    SecureSessionEstablished {
        dest_hex: String,
        role: LinkRole,
    },
    /// A-S4c2: the secure session was NOT established (timeout/identity-binding/
    /// MLS error/LP rejected). The UI removes "establishing…".
    SecureSessionFailed {
        dest_hex: String,
        reason: String,
    },
    /// MSGR-ATTACH-progress: send progress of a large attachment
    /// (Resource-over-Link, sender-side). `progress ∈ [0.0..1.0]`. UI
    /// shows a LinearProgressIndicator in the sender's Bubble.
    ResourceSendProgress {
        send_id: String,
        progress: f32,
    },
    /// MSGR-ATTACH-progress-rx: RECEIVE progress of a large attachment
    /// (Resource-over-Link, recipient-side). `progress ∈ [0.0..1.0]`.
    /// The receiver has no send_id; the key is `rhash_hex` (32 hex chars).
    /// The UI draws a placeholder on the first event and removes it on the next
    /// LxmfReceived from the same source (when the payload has assembled).
    ResourceReceiveProgress {
        rhash_hex: String,
        progress: f32,
    },
    /// MSGR-READ: an incoming read receipt was applied — the UI must mark the
    /// outbox messages for `peer_hash_hex` with `lxmf_timestamp <=
    /// read_to_f64` as read (✓✓ blue in the Bubble). `count` =
    /// the number of marked rows (0 = idempotent re-mark).
    ReadReceiptApplied {
        peer_hash_hex: String,
        read_to_f64: f64,
        count: u64,
    },
    /// MSGR-REACT (fresh-outbox-ts fix): right after `outbox_set_lxmf_
    /// timestamp` the UI receives the Rust-exact wire ts of the freshly sent
    /// message. The UI patches `ChatMsg.lxmfTimestampF64` by `send_id` —
    /// after that, reactions to the freshly sent message (peer→mine AND self-react)
    /// work live without an app restart.
    OutboxLxmfTimestampSet {
        send_id: String,
        ts_f64: f64,
    },
    /// MSGR-REACT: a reaction was applied to an outbox/inbox row — the UI draws
    /// an emoji chip under the bubble with `lxmf_timestamp == target_ts_f64`.
    /// `side` determines the slot: Mine (our reaction, local echo
    /// SendReaction, or someone else's in the rare self-react case) or Theirs
    /// (the peer's). `emoji=""` ⇒ unreact (the UI removes the chip). `count`=0 ⇒
    /// the store did not find the target_ts (legacy/pre-v9 row); the UI usually
    /// shows it optimistically.
    ReactionApplied {
        peer_hash_hex: String,
        target_ts_f64: f64,
        emoji: String,
        side: ReactionSide,
        count: u64,
    },
    /// MSGR-CHANNEL C-S2: a channel post was accepted. `source_hash_hex` =
    /// the owner's dest-hash (verified sender == roster.owner_identity on the
    /// Rust side). The UI draws the post in the roster view (NOT in a DM). Empty
    /// content = a legal post (Telegram style: a single emoji may be a
    /// "photo" + caption-only — not supported yet). content = UTF-8
    /// text; posts stripped of verified=false do NOT land HERE
    /// (LxmfOutcome::from_parsed zeroes channel_id for !verified).
    ChannelPostReceived {
        roster_id_hex: String,
        source_hash_hex: String,
        timestamp_unix: f64,
        content: String,
        /// MSGR-GROUP G-S1: hex Ed25519 pubkey of the original author if the
        /// post arrived via owner-relay (group policy). The UI draws "Bob:".
        /// `None` for direct owner posts / channels.
        relayed_from_hex: Option<String>,
    },
    /// MSGR-EDITDEL B3: the peer edits its message to us. The UI updates the
    /// Bubble with `lxmf_timestamp_f64 == target_ts_f64` from `peer_hash_hex`:
    /// replace the text with `new_content` and show the "(edited)" label.
    /// `count`=0 ⇒ the store did not find the target (legacy/pre-v12 row).
    EditApplied {
        peer_hash_hex: String,
        target_ts_f64: f64,
        new_content: String,
        edit_at_ms: i64,
        count: u64,
    },
    /// MSGR-EDITDEL B3: the peer deletes its message to us. The UI replaces the
    /// Bubble with a placeholder "(deleted)"; the original content is still in the
    /// store (carry — a tombstone wipe is possible later).
    DeleteApplied {
        peer_hash_hex: String,
        target_ts_f64: f64,
        deleted_at_ms: i64,
        count: u64,
    },
    /// MSGR-TYPING: the peer sent a typing marker. The UI shows "X is typing…"
    /// for 8 seconds; each new event extends the timer. Verified-only.
    TypingReceived {
        peer_hash_hex: String,
    },
    /// SCRSEC-2 A: the peer sent a screen policy. The UI persists it per conversation
    /// and FLAG_SECUREs the chat screen with this peer. Verified-only.
    ScreenPolicyReceived {
        peer_hash_hex: String,
        no_screenshot: bool,
        /// FWD-POLICY (item 15): the second flag of the same policy message —
        /// the peer asks not to take its messages out of the chat. The UI hides actions
        /// that copy someone else's message outward (today that is "Save to
        /// favourites"). An old client does not send the flag ⇒ `false`.
        no_forward: bool,
    },
    /// MSGR-PROFILE (item 16): the peer sent its micro-avatar (WebP,
    /// ≤ `min_lxmf::MAX_AVATAR_BYTES`). The UI puts it on the contact card and
    /// draws it instead of the initial. Verified-only.
    AvatarReceived {
        peer_hash_hex: String,
        avatar: Vec<u8>,
    },
    /// SCRSEC-2 notification: the peer took a screenshot of our chat. The UI shows
    /// a "N took a screenshot" line. Verified-only.
    ScreenshotTaken {
        peer_hash_hex: String,
    },
    /// FT-net4 bug-2/7 (sealed inbound spool, M4): an incoming DM went into the sealed
    /// spool while the DEK was locked (the app is backgrounded). The content is NOT carried
    /// (it arrives on drain after unlock) — only `source_hash_hex`, for a content-less
    /// notification "new message [from X]". MinService (FGS) posts it in the background.
    BackgroundMessageSpooled {
        source_hash_hex: String,
    },
    /// GROUP-leave-wire S2: the owner received a "I am leaving" signal from a member.
    /// node.rs has already run `roster_remove_member`. The UI updates the list.
    /// `member_source_hash_hex` = truncated 16B dest_hash of the sender.
    RosterMemberLeft {
        roster_id_hex: String,
        member_source_hash_hex: String,
    },
    /// `ONBOARD-3` join-wire: the owner checked the invite signature in the join request
    /// and entered the one who joined via the link as a member (node.rs has already run
    /// `roster_add_member`). The UI updates the members list.
    /// `member_source_hash_hex` = truncated 16B dest_hash of the joiner.
    RosterMemberJoined {
        roster_id_hex: String,
        member_source_hash_hex: String,
    },
    /// GROUP-remove-wire S2: the owner of a roster removed member M; this event
    /// is emitted at a member **not equal to M** (another participant). node.rs has already
    /// run `roster_remove_member`. The UI updates the members list.
    /// `member_identity_hex` = 64B pubkey of the excluded one (128 hex chars).
    RosterMemberRemoved {
        roster_id_hex: String,
        member_identity_hex: String,
    },
    /// GROUP-remove-wire S2: I was removed from roster R. node.rs ran
    /// `roster_delete(R)` locally. The UI closes RosterViewScreen and
    /// hides the roster from the list.
    RosterRemovedSelf {
        roster_id_hex: String,
    },
    /// `ROSTER-ADD-MEMBER-NO-PRODUCTION-PATH`: a roster owner pushed us an
    /// invite instead of a QR code or share link. The node has verified the
    /// sender, the owner signature inside the blob and that the sender is that
    /// owner, but has NOT mutated the store: the UI asks the user and on accept
    /// calls `roster_accept(invite_bytes)`, the same path as a QR invite.
    RosterInviteReceived {
        roster_id_hex: String,
        name: String,
        policy: FfiRosterPolicy,
        invite_bytes: Vec<u8>,
    },
    /// GROUP-FS F4: an MLS group was created locally (via the `create_group` command
    /// or via handle_welcome from the owner). `group_id_hex` = `Session::
    /// group_id_bytes` (hex). `members_hex` — the LXMF dest hashes of the members known
    /// at this moment (hex, including us). The owner after create_group:
    /// `members=[me]`; a member after Welcome: `members=[owner, me]`.
    ///
    /// F11-S1: `previous_membership` — a sticky flag (rejoin distinction).
    /// `true` ⇒ rejoin (there was a tombstone from F9 leave/remove); `false` ⇒
    /// fresh join or owner. UI: with `true` it draws a separator "new
    /// messages since [this Welcome]".
    GroupCreated {
        group_id_hex: String,
        members_hex: Vec<String>,
        previous_membership: bool,
    },
    /// `GROUP-UNPINNED-WELCOME-JOINS-SILENTLY`: an invitation to a group came from
    /// someone whose key is not pinned, and the node **did not join**. The UI shows a
    /// question line: who sent it (`sender_hex`), which group it is and the name it
    /// is called by. The answer is `answer_group_invite`; `GroupCreated`
    /// arrives only after "yes".
    ///
    /// **Do not generate notifications for this event** — it is part of the rule, not
    /// decoration: the notification stays with the QR invitation, otherwise a
    /// stranger would get a person's shade for the price of a single message.
    GroupInviteOffered {
        sender_hex: String,
        group_id_hex: String,
        owner_dest_hex: String,
        /// Always `true` on this path: without a pin the address from the binding is not
        /// linked to the key next to it. The UI writes "owner not confirmed"
        /// and keeps the mark for the whole life of the group.
        owner_unverified: bool,
        /// How many earlier invitations from this same sender this row
        /// superseded (a sender has exactly one row).
        superseded: u32,
    },
    /// `GROUP-UNPINNED-WELCOME-JOINS-SILENTLY`: invitations from senders for whom
    /// there is no room in the question queue are not shown at all. This is the
    /// only aggregate row under the list; `count` — how many DISTINCT
    /// senders were refused in the current window. Nothing is sent to the senders
    /// themselves: a refusal that replied would confirm that the address is alive.
    GroupInvitesRefused {
        count: u64,
    },
    /// GROUP-FS F4: a pending invite expired (1h TTL). The UI draws "could not
    /// invite X". Within that hour `kp_req` was repeated automatically
    /// (every 5 s tick), so expiry = the addressee never replied at all.
    GroupMemberInviteFailed {
        group_id_hex: String,
        member_source_hash_hex: String,
        reason: String,
    },
    /// GROUP-FS F5: an incoming group application message was decrypted.
    /// The UI finds the chat by `group_id_hex` and draws the UTF-8
    /// `plaintext` from `sender_hex`. The MLS-internal sender verify is already done; the LXMF
    /// transport verify additionally protects the pointer to the session.
    GroupMessageReceived {
        group_id_hex: String,
        sender_hex: String,
        plaintext: Vec<u8>,
        /// TASK-291: `GroupHistoryItem.ts_ms` of the same row; with the
        /// sender and the text it keys the UI's dedup of history and live.
        ts_ms: i64,
    },
    /// GROUP-FS F6 S2: a new member was added to the group (owner side).
    /// UI draws "Y was added to the group". `new_epoch` — the current
    /// epoch, for diagnostics / the F9 rejoin distinction.
    GroupMemberAdded {
        group_id_hex: String,
        member_dest_hash_hex: String,
        new_epoch: u64,
    },
    /// `GROUP-CONTROL-NO-APPLY-ACK`: `member_dest_hash_hex` confirmed
    /// (`min:group_ack`) it applied the Welcome/Commit we sent it. UI
    /// transition (decision 2026-09-14): "Invited" (`GroupMemberAdded`) →
    /// "In group" (this event) — exactly two states, no intermediate.
    GroupMemberJoinConfirmed {
        group_id_hex: String,
        member_dest_hash_hex: String,
        epoch: u64,
    },
    /// GROUP-FS F6 S2: receiver-side emit after `apply_commit` —
    /// an existing member advanced to the new epoch. UI: "group membership
    /// updated" (the concrete add/remove diff is an F11 carry).
    GroupCommitApplied {
        group_id_hex: String,
        new_epoch: u64,
    },
    /// GROUP-FS F8 S1: a member was removed from the group (owner-side emit after
    /// `remove_member` + Commit fan-out). UI draws "X removed Y" and
    /// drops the removed member from its own GroupStore. The removed member learns
    /// it via `GroupCommitApplied` (forward secrecy: its MLS session
    /// stops decrypting new messages).
    GroupMemberRemoved {
        group_id_hex: String,
        member_dest_hash_hex: String,
        new_epoch: u64,
    },
    /// `GROUP-ADMIN-REMOVE-NO-CRED-MAP`: `remove_group_member` was refused,
    /// the group membership did NOT change.
    ///
    /// UI must return the member's row to its original state and show the
    /// `reason`. Until this event the refusal lived only in the Rust log: the button
    /// "remove" did nothing and stayed silent about it.
    ///
    /// `reason` is human-readable text; do not branch on it.
    /// In practice there are three causes: the member's credential is unknown to us (we did not
    /// invite them and joined not via their Welcome), the member is the group's owner,
    /// the member is us (for ourselves there is `leave_group`).
    GroupMemberRemoveFailed {
        group_id_hex: String,
        member_dest_hash_hex: String,
        reason: String,
    },
    /// GROUP-FS F8 S2: self-leave emit. The local state is dropped; the UI
    /// must remove the chat from the list + `GroupStore.forget(group_id)`.
    GroupLeft {
        group_id_hex: String,
    },
    /// GROUP-FS F8 S2: receiver-side emit on an incoming `min:mls_left` hint
    /// from a departing member. The UI draws "X left the group" (NOT an MLS Commit;
    /// the group's epoch is not advanced for the meta recipient — the next
    /// owner Remove is needed). `member_identity_hash_hex` = identity level
    /// (mirror of `GroupMessageReceived.sender_hex`).
    GroupMemberLeft {
        group_id_hex: String,
        member_identity_hash_hex: String,
    },
    /// GROUP-FS F9 S3: kicked-side emit on an incoming `min:mls_kicked` hint
    /// from the owner. The local state is dropped (tombstone-leave); the UI must
    /// remove the chat from the list + `GroupStore.forget(group_id)` + (optionally)
    /// show a toast "you were removed from X". Mirror of the `GroupLeft` self-action.
    GroupKicked {
        group_id_hex: String,
    },
    /// A member other than the inviter confirmed the group we
    /// joined. Sent once; the UI drops the "only the inviter has confirmed"
    /// banner for good.
    GroupLivenessConfirmed {
        group_id_hex: String,
    },
    /// Where the copy of one group message for one member stands. Sent at
    /// fanout, when an unproven copy is parked on the propagation node,
    /// and when the member's proof arrives. Keyed by `msg_ts_ms`, the
    /// timestamp of `SendGroupMessage`.
    GroupCopyStatus {
        group_id_hex: String,
        msg_ts_ms: i64,
        member_dest_hash_hex: String,
        status: GroupCopy,
    },
    /// The role of `target_dest_hash_hex` in the group state changed to
    /// `new_role` (0=Owner/1=Admin/2=Member) after an applied commit.
    /// The UI updates the member's roster badge. Rejected commits never
    /// arrive here.
    GroupRoleChanged {
        group_id_hex: String,
        target_dest_hash_hex: String,
        new_role: u8,
    },
    /// GROUP-ROLES S7: snapshot reply to [`NodeApi::request_group_roles`].
    /// `members` — the roles of the requested members, as `F` reads them over the current
    /// group state; `open` — the group's openness (a Member may invite ⇔ open).
    /// `my_invite_role` (`GROUP-BURST-ANCHOR-FROM-RATCHET-TREE` S5) — our own
    /// invite-authorized role RIGHT NOW (wire byte,
    /// 0=Owner/1=Admin/2=Member) — what `F` gives our leaf key.
    /// The UI hydrates per-member badges and computes
    /// affordances (`GroupPerms.canInvite`) from it, not from `members[self]`.
    /// Unknown group ⇒ empty `members` + `open=false` + `my_invite_role=2`.
    /// Live deltas are `GroupRoleChanged`.
    GroupRolesSnapshot {
        group_id_hex: String,
        members: Vec<GroupMemberRole>,
        open: bool,
        my_invite_role: u8,
        /// Only the inviter has confirmed the epoch we joined at —
        /// the chat shows the banner while this holds.
        only_inviter_vouches: bool,
    },
    /// GROUP-FS F10 S1: ack after `block_group_member`. The UI adds
    /// `member_dest_hash_hex` to the local blocklist (incremental cache).
    /// `inserted=false` ⇒ state did not change here: an idempotent repeat or a
    /// [`NodeApi::request_group_blocklist`] hydration. The UI adds the member
    /// either way (Set semantics); ignoring it would lose the hydration.
    GroupMemberBlocked {
        group_id_hex: String,
        member_dest_hash_hex: String,
        inserted: bool,
    },
    /// GROUP-FS F10 S1: ack after `unblock_group_member`. Mirror of
    /// [`Self::GroupMemberBlocked`].
    GroupMemberUnblocked {
        group_id_hex: String,
        member_dest_hash_hex: String,
        removed: bool,
    },
    /// GROUP-FS F10 S2: `add_group_member` was rejected because the target is
    /// blocked in this group. UI: "cannot invite — the user is blocked".
    /// Mirror of the `GroupMemberInviteFailed`-style.
    GroupMemberBlockedReject {
        group_id_hex: String,
        member_dest_hash_hex: String,
    },
    /// GROUP-FS F10 S4: ack after `generate_invite_token`. The UI builds the QR
    /// `min://invite?gid=<group_id_hex>&inviter=<self_hex>&key=<inviter_key_hex>&token=<token_hex>`.
    ///
    /// `GROUP-FABRICATED-IN-OWNERS-NAME`: `inviter_key_hex` — 64 hex characters of the
    /// Ed25519 signing key of this node. Without it the scanner cannot
    /// tell the inviter's group from a group fabricated in their name.
    InviteTokenGenerated {
        group_id_hex: String,
        inviter_key_hex: String,
        token_hex: String,
    },
    /// GROUP-FS F10 S4: an incoming `min:qr_invite` validated on the owner side.
    /// kp_req to the scanner was sent; the UI gets the usual `GroupMemberAdded`,
    /// the scanner gets `GroupCreated` (welcomed path) after the Welcome. The event serves
    /// logging only (the UI rarely shows this hint).
    QrInviteAccepted {
        group_id_hex: String,
        scanner_dest_hash_hex: String,
    },
    /// `PKT-F10d` **G1**: a mail-pull pass from a propagation node
    /// ([`NodeApi::sync_propagation`]).
    ///
    /// A flat view of the core enum `PropagationSyncStatus` — UniFFI does not carry
    /// nested enums with data across the boundary cheaply, and the UI shows one status line
    /// anyway. `state` — **stable** strings;
    /// Kotlin matches on them:
    /// - `"no_node"` — nothing to pull from (the node is not configured, its path is unknown,
    ///   or it declared that it does not store mail); the reason is in `reason`;
    /// - `"linking"` — setting up a Link to the node;
    /// - `"requested"` — the list was requested;
    /// - `"offered"` — the node replied: `available` offered in this page,
    ///   `wanted` of them requested. There may be several pages per sync
    ///   (`"requested"` → `"offered"` repeat) until the queue runs out;
    ///   `available > wanted` — part of what was offered was already requested in this
    ///   sync (this is not the end), and `wanted = 0` — a guaranteed
    ///   end: there is nothing more to ask for;
    /// - `"failed"` — a refusal from the node or a dropped connection; the reason is in `reason`.
    ///
    /// There is deliberately no terminal "sync complete": the bodies arrive as
    /// separate Resources and appear as ordinary [`NodeEvent::LxmfReceived`].
    PropagationSyncState {
        state: String,
        available: u32,
        wanted: u32,
        reason: String,
    },
    /// A-S1 S4a: the responder detected MLS state drift via a restore-LR.
    /// The UI must show "The session with this contact is out of sync.
    /// Reset and start over?" and (on Reset) call
    /// [`NodeApi::reset_ratchet`] with the same `peer_credential_pk_hex`.
    /// The epochs are given for diagnostics (the UI may show "N vs N").
    SessionDesyncDetected {
        peer_credential_pk_hex: String,
        own_epoch: u64,
        peer_epoch: u64,
    },
    /// `PROP-ACK-MVP`: announce of a propagation node — a mirror of
    /// [`min_node::NodeEvent::PropagationNodeAnnounced`]. Separate from
    /// `AnnounceReceived`, so that Kotlin can build the list of nodes WITHOUT
    /// auto-selecting the first one heard.
    PropagationNodeAnnounced {
        destination_hash_hex: String,
        /// The node accepts mail right now; `false` — show a "does not accept
        /// mail now" badge, do not block the choice.
        enabled: bool,
        /// The PoW cost in bits the node requires for an upload.
        stamp_cost: u32,
        /// The node's name for the UI. May be empty.
        name: String,
    },
    /// `CHANNEL-S4`: the found channels changed — an announce,
    /// a verified card or a catalog; re-read `channels_discovered`.
    ChannelDiscoveryChanged,
    /// `CHANNEL-S4`: a card or catalog fetch failed; `reason` is for the log.
    ChannelDiscoveryFailed {
        reason: String,
    },
    /// `channel_create` hosted the channel; it is announced and
    /// kept in the store from now on.
    ChannelHosted {
        channel_hex: String,
    },
    /// The node refused to host the channel.
    ChannelHostRefused {
        reason: String,
    },
    /// `channel_publish` stored the post on this host.
    ChannelPostPublished {
        channel_hex: String,
        publisher_hex: String,
        seq: u64,
    },
    ChannelPostRefused {
        channel_hex: String,
        reason: String,
    },
    /// The answer to `channel_pull`. `rejected` counts posts that
    /// did not verify or open; `more` — the source holds posts past these.
    ChannelPostsPulled {
        channel_hex: String,
        posts: Vec<channels::PulledChannelPost>,
        rejected: u32,
        more: bool,
    },
    ChannelPullFailed {
        channel_hex: String,
        reason: String,
    },
    /// The archive of `node_hex` took the post.
    ChannelPostArchived {
        channel_hex: String,
        node_hex: String,
    },
    ChannelArchiveFailed {
        channel_hex: String,
        node_hex: String,
        reason: String,
    },
    /// `channel_join` got `keys` content keys; pulls open posts.
    ChannelJoined {
        channel_hex: String,
        keys: u32,
    },
    ChannelJoinFailed {
        channel_hex: String,
        reason: String,
    },
    /// A private channel hosted here started a new key; `members`
    /// remain.
    ChannelKeyRotated {
        channel_hex: String,
        members: u32,
    },
    ChannelMemberRemoveFailed {
        channel_hex: String,
        reason: String,
    },
    /// Distinct readers of a hosted channel in `week`.
    ChannelReadersCounted {
        channel_hex: String,
        week: u32,
        estimate: u64,
    },
    ChannelReadersFailed {
        channel_hex: String,
        reason: String,
    },
}

/// MSGR-REACT: which of the two reaction slots in the row. A mirror of
/// [`min_store::ReactionSide`] for the UniFFI binding (Kotlin enum).
#[derive(uniffi::Enum, Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReactionSide {
    Mine,
    Theirs,
}

impl From<min_store::ReactionSide> for ReactionSide {
    fn from(s: min_store::ReactionSide) -> Self {
        match s {
            min_store::ReactionSide::Mine => Self::Mine,
            min_store::ReactionSide::Theirs => Self::Theirs,
        }
    }
}

/// Conversion core event → FFI event. `None` is reserved for core
/// variants without an FFI mirror (at present there are none — all events
/// pass through); `recv_event` filters out `None`s transparently anyway, as
/// forward-compat insurance for future internal-only variants.
fn convert_core_event(core: CoreEvent) -> Option<NodeEvent> {
    let ev = match core {
        // ANNOUNCE-A3b: fetching the peer's PQ keys is an internal protocol matter.
        // The UI need not know about it (the user does not choose whether to download
        // the keys), so these are the first variants WITHOUT an FFI mirror — exactly the
        // case `None` is reserved for here. The consumer is
        // A4 (lazy fetch) inside `node_loop`.
        CoreEvent::PqBundleBound { .. }
        | CoreEvent::PqPrekeyBound { .. }
        | CoreEvent::PqBundleFailed { .. } => return None,
        // `LINK-PQ-UPGRADE`: the upgrade of a Link is the protocol's business
        // in the first slice; its caller is inside `node_loop`, and the numbers
        // are counters of the metrics snapshot.
        CoreEvent::LinkPqUpgraded { .. }
        | CoreEvent::LinkPqUpgradeFailed { .. }
        | CoreEvent::LinkPqInboundUpgradeFailed { .. } => return None,
        // `CHANNEL-S4`: the node has recorded what it found; the app re-reads
        // the list.
        CoreEvent::ChannelAnnounced { .. }
        | CoreEvent::ChannelCardFetched { .. }
        | CoreEvent::ChannelCatalogFetched { .. } => NodeEvent::ChannelDiscoveryChanged,
        CoreEvent::ChannelCardFailed { reason, .. }
        | CoreEvent::ChannelCatalogFailed { reason, .. } => {
            NodeEvent::ChannelDiscoveryFailed { reason }
        }
        // Hosting, posts, the archive, membership and readers.
        CoreEvent::ChannelHosted { destination_hash } => NodeEvent::ChannelHosted {
            channel_hex: hex::encode(destination_hash),
        },
        CoreEvent::ChannelHostRefused { reason } => NodeEvent::ChannelHostRefused { reason },
        CoreEvent::ChannelPostPublished {
            destination_hash,
            publisher,
            seq,
            ..
        } => NodeEvent::ChannelPostPublished {
            channel_hex: hex::encode(destination_hash),
            publisher_hex: hex::encode(publisher),
            seq,
        },
        CoreEvent::ChannelPostRefused {
            destination_hash,
            reason,
        } => NodeEvent::ChannelPostRefused {
            channel_hex: hex::encode(destination_hash),
            reason,
        },
        CoreEvent::ChannelPostsPulled {
            destination_hash,
            posts,
            rejected,
            more,
        } => NodeEvent::ChannelPostsPulled {
            channel_hex: hex::encode(destination_hash),
            posts: posts.into_iter().map(Into::into).collect(),
            rejected: u32::try_from(rejected.len()).unwrap_or(u32::MAX),
            more,
        },
        CoreEvent::ChannelPullFailed {
            destination_hash,
            reason,
        } => NodeEvent::ChannelPullFailed {
            channel_hex: hex::encode(destination_hash),
            reason,
        },
        CoreEvent::ChannelPostArchived {
            destination_hash,
            node,
        } => NodeEvent::ChannelPostArchived {
            channel_hex: hex::encode(destination_hash),
            node_hex: hex::encode(node),
        },
        CoreEvent::ChannelArchiveFailed {
            destination_hash,
            node,
            reason,
        } => NodeEvent::ChannelArchiveFailed {
            channel_hex: hex::encode(destination_hash),
            node_hex: hex::encode(node),
            reason,
        },
        CoreEvent::ChannelJoined {
            destination_hash,
            keys,
        } => NodeEvent::ChannelJoined {
            channel_hex: hex::encode(destination_hash),
            keys: u32::try_from(keys).unwrap_or(u32::MAX),
        },
        CoreEvent::ChannelJoinFailed {
            destination_hash,
            reason,
        } => NodeEvent::ChannelJoinFailed {
            channel_hex: hex::encode(destination_hash),
            reason,
        },
        CoreEvent::ChannelKeyRotated {
            destination_hash,
            members,
        } => NodeEvent::ChannelKeyRotated {
            channel_hex: hex::encode(destination_hash),
            members: u32::try_from(members).unwrap_or(u32::MAX),
        },
        CoreEvent::ChannelMemberRemoveFailed {
            destination_hash,
            reason,
        } => NodeEvent::ChannelMemberRemoveFailed {
            channel_hex: hex::encode(destination_hash),
            reason,
        },
        CoreEvent::ChannelReadersCounted {
            destination_hash,
            week,
            estimate,
        } => NodeEvent::ChannelReadersCounted {
            channel_hex: hex::encode(destination_hash),
            week,
            estimate,
        },
        CoreEvent::ChannelReadersFailed {
            destination_hash,
            reason,
        } => NodeEvent::ChannelReadersFailed {
            channel_hex: hex::encode(destination_hash),
            reason,
        },
        CoreEvent::AnnounceReceived {
            destination_hash,
            identity_hash,
            app_data,
        } => {
            // MSGR-PROFILE: app_data — profile-v1 (name+status) or legacy
            // plain-name; decode tells them apart by tag and falls back.
            let profile = min_node::profile::decode(&app_data);
            NodeEvent::AnnounceReceived {
                destination_hash_hex: hex::encode(destination_hash),
                identity_hash_hex: identity_hash.map(hex::encode),
                app_data: profile.name,
                status_text: profile.status,
                endpoint: profile.endpoint.map(|hint| EndpointHint {
                    node_key_hex: hex::encode(hint.node_key),
                    addr: hint.addr.to_string(),
                }),
            }
        }
        CoreEvent::LxmfReceived {
            source_hash,
            timestamp,
            title,
            content,
            verified,
            reply_quote,
            image,
            files,
            resource_rhash_hex,
            via_relay,
        } => NodeEvent::LxmfReceived {
            source_hash_hex: hex::encode(source_hash),
            timestamp_unix: timestamp,
            title: String::from_utf8_lossy(&title).into_owned(),
            content: String::from_utf8_lossy(&content).into_owned(),
            verified,
            reply_quote,
            image: image.map(|(name, bytes)| Attachment { name, bytes }),
            files: files
                .into_iter()
                .map(|(name, bytes)| Attachment { name, bytes })
                .collect(),
            resource_rhash_hex,
            via_relay,
        },
        CoreEvent::PeerConnected { addr } => NodeEvent::PeerConnected {
            addr: fmt_transport_addr(&addr),
        },
        CoreEvent::PeerDisconnected { addr } => NodeEvent::PeerDisconnected {
            addr: fmt_transport_addr(&addr),
        },
        CoreEvent::LinkEstablished { link_id, role } => NodeEvent::LinkEstablished {
            link_id_hex: hex::encode(link_id),
            role: role.into(),
        },
        CoreEvent::LinkIdentified { link_id, pubkey64 } => NodeEvent::LinkIdentified {
            link_id_hex: hex::encode(link_id),
            pubkey64_hex: hex::encode(pubkey64),
        },
        CoreEvent::SendReceipt { send_id, status } => NodeEvent::SendReceipt {
            send_id,
            status: status.into(),
        },
        CoreEvent::SecureSessionEstablished { dest_hash, role } => {
            NodeEvent::SecureSessionEstablished {
                dest_hex: hex::encode(dest_hash),
                role: role.into(),
            }
        }
        CoreEvent::SecureSessionFailed { dest_hash, reason } => NodeEvent::SecureSessionFailed {
            dest_hex: hex::encode(dest_hash),
            reason,
        },
        CoreEvent::ResourceSendProgress { send_id, progress } => {
            NodeEvent::ResourceSendProgress { send_id, progress }
        }
        CoreEvent::ResourceReceiveProgress {
            rhash_hex,
            progress,
        } => NodeEvent::ResourceReceiveProgress {
            rhash_hex,
            progress,
        },
        CoreEvent::ReadReceiptApplied {
            peer_hash,
            read_to_f64,
            count,
        } => NodeEvent::ReadReceiptApplied {
            peer_hash_hex: hex::encode(peer_hash),
            read_to_f64,
            count,
        },
        CoreEvent::ReactionApplied {
            peer_hash,
            target_ts_f64,
            emoji,
            side,
            count,
        } => NodeEvent::ReactionApplied {
            peer_hash_hex: hex::encode(peer_hash),
            target_ts_f64,
            emoji,
            side: side.into(),
            count,
        },
        CoreEvent::OutboxLxmfTimestampSet { send_id, ts_f64 } => {
            NodeEvent::OutboxLxmfTimestampSet { send_id, ts_f64 }
        }
        CoreEvent::ChannelPostReceived {
            roster_id_hex,
            source_hash,
            timestamp,
            content,
            relayed_from_hex,
        } => NodeEvent::ChannelPostReceived {
            roster_id_hex,
            source_hash_hex: hex::encode(source_hash),
            timestamp_unix: timestamp,
            content: String::from_utf8_lossy(&content).into_owned(),
            relayed_from_hex,
        },
        CoreEvent::EditApplied {
            peer_hash,
            target_ts_f64,
            new_content,
            edit_at_ms,
            count,
        } => NodeEvent::EditApplied {
            peer_hash_hex: hex::encode(peer_hash),
            target_ts_f64,
            new_content: String::from_utf8_lossy(&new_content).into_owned(),
            edit_at_ms,
            count,
        },
        CoreEvent::DeleteApplied {
            peer_hash,
            target_ts_f64,
            deleted_at_ms,
            count,
        } => NodeEvent::DeleteApplied {
            peer_hash_hex: hex::encode(peer_hash),
            target_ts_f64,
            deleted_at_ms,
            count,
        },
        CoreEvent::TypingReceived { peer_hash } => NodeEvent::TypingReceived {
            peer_hash_hex: hex::encode(peer_hash),
        },
        CoreEvent::ScreenPolicyReceived {
            peer_hash,
            no_screenshot,
            no_forward,
        } => NodeEvent::ScreenPolicyReceived {
            peer_hash_hex: hex::encode(peer_hash),
            no_screenshot,
            no_forward,
        },
        CoreEvent::AvatarReceived { peer_hash, avatar } => NodeEvent::AvatarReceived {
            peer_hash_hex: hex::encode(peer_hash),
            avatar,
        },
        CoreEvent::ScreenshotTaken { peer_hash } => NodeEvent::ScreenshotTaken {
            peer_hash_hex: hex::encode(peer_hash),
        },
        CoreEvent::BackgroundMessageSpooled { source_hash } => {
            NodeEvent::BackgroundMessageSpooled {
                source_hash_hex: hex::encode(source_hash),
            }
        }
        CoreEvent::RosterMemberLeft {
            roster_id_hex,
            member_source_hash,
        } => NodeEvent::RosterMemberLeft {
            roster_id_hex,
            member_source_hash_hex: hex::encode(member_source_hash),
        },
        CoreEvent::RosterMemberJoined {
            roster_id_hex,
            member_source_hash,
        } => NodeEvent::RosterMemberJoined {
            roster_id_hex,
            member_source_hash_hex: hex::encode(member_source_hash),
        },
        CoreEvent::RosterMemberRemoved {
            roster_id_hex,
            member_identity_hex,
        } => NodeEvent::RosterMemberRemoved {
            roster_id_hex,
            member_identity_hex,
        },
        CoreEvent::RosterRemovedSelf { roster_id_hex } => {
            NodeEvent::RosterRemovedSelf { roster_id_hex }
        }
        CoreEvent::RosterInviteReceived {
            roster_id_hex,
            name,
            policy,
            invite_bytes,
        } => NodeEvent::RosterInviteReceived {
            roster_id_hex,
            name,
            policy: policy_to_ffi(policy),
            invite_bytes,
        },
        CoreEvent::GroupCreated {
            group_id,
            members,
            previous_membership,
        } => NodeEvent::GroupCreated {
            group_id_hex: hex::encode(&group_id),
            members_hex: members.iter().map(hex::encode).collect(),
            previous_membership,
        },
        CoreEvent::GroupInviteOffered {
            sender,
            group_id,
            owner_dest,
            owner_unverified,
            superseded,
        } => NodeEvent::GroupInviteOffered {
            sender_hex: hex::encode(sender),
            group_id_hex: hex::encode(&group_id),
            owner_dest_hex: hex::encode(owner_dest),
            owner_unverified,
            superseded,
        },
        CoreEvent::GroupInvitesRefused { count } => NodeEvent::GroupInvitesRefused { count },
        CoreEvent::GroupMemberInviteFailed {
            group_id,
            member_source_hash,
            reason,
        } => NodeEvent::GroupMemberInviteFailed {
            group_id_hex: hex::encode(&group_id),
            member_source_hash_hex: hex::encode(member_source_hash),
            reason,
        },
        CoreEvent::GroupMessageReceived {
            group_id,
            sender,
            plaintext,
            ts_ms,
        } => NodeEvent::GroupMessageReceived {
            group_id_hex: hex::encode(&group_id),
            sender_hex: hex::encode(sender),
            plaintext,
            ts_ms,
        },
        CoreEvent::GroupMemberAdded {
            group_id,
            member_dest_hash,
            new_epoch,
        } => NodeEvent::GroupMemberAdded {
            group_id_hex: hex::encode(&group_id),
            member_dest_hash_hex: hex::encode(member_dest_hash),
            new_epoch,
        },
        CoreEvent::GroupMemberJoinConfirmed {
            group_id,
            member_dest_hash,
            epoch,
        } => NodeEvent::GroupMemberJoinConfirmed {
            group_id_hex: hex::encode(&group_id),
            member_dest_hash_hex: hex::encode(member_dest_hash),
            epoch,
        },
        CoreEvent::GroupCommitApplied {
            group_id,
            new_epoch,
        } => NodeEvent::GroupCommitApplied {
            group_id_hex: hex::encode(&group_id),
            new_epoch,
        },
        CoreEvent::GroupMemberRemoved {
            group_id,
            member_dest_hash,
            new_epoch,
        } => NodeEvent::GroupMemberRemoved {
            group_id_hex: hex::encode(&group_id),
            member_dest_hash_hex: hex::encode(member_dest_hash),
            new_epoch,
        },
        CoreEvent::GroupMemberRemoveFailed {
            group_id,
            member_dest_hash,
            reason,
        } => NodeEvent::GroupMemberRemoveFailed {
            group_id_hex: hex::encode(&group_id),
            member_dest_hash_hex: hex::encode(member_dest_hash),
            reason,
        },
        CoreEvent::GroupLeft { group_id } => NodeEvent::GroupLeft {
            group_id_hex: hex::encode(&group_id),
        },
        CoreEvent::GroupMemberLeft {
            group_id,
            member_identity_hash,
        } => NodeEvent::GroupMemberLeft {
            group_id_hex: hex::encode(&group_id),
            member_identity_hash_hex: hex::encode(member_identity_hash),
        },
        CoreEvent::GroupKicked { group_id } => NodeEvent::GroupKicked {
            group_id_hex: hex::encode(&group_id),
        },
        CoreEvent::GroupLivenessConfirmed { group_id } => NodeEvent::GroupLivenessConfirmed {
            group_id_hex: hex::encode(&group_id),
        },
        CoreEvent::GroupCopyStatus {
            group_id,
            msg_ts_ms,
            member_dest_hash,
            status,
        } => NodeEvent::GroupCopyStatus {
            group_id_hex: hex::encode(&group_id),
            msg_ts_ms,
            member_dest_hash_hex: hex::encode(member_dest_hash),
            status: status.into(),
        },
        CoreEvent::GroupRoleChanged {
            group_id,
            target_dest_hash,
            new_role,
        } => NodeEvent::GroupRoleChanged {
            group_id_hex: hex::encode(&group_id),
            target_dest_hash_hex: hex::encode(target_dest_hash),
            new_role,
        },
        CoreEvent::GroupRolesSnapshot {
            group_id,
            members,
            open,
            my_invite_role,
            only_inviter_vouches,
        } => NodeEvent::GroupRolesSnapshot {
            group_id_hex: hex::encode(&group_id),
            members: members
                .into_iter()
                .map(|(dest, role)| GroupMemberRole {
                    dest_hash_hex: hex::encode(dest),
                    role,
                })
                .collect(),
            open,
            my_invite_role,
            only_inviter_vouches,
        },
        CoreEvent::GroupMemberBlocked {
            group_id,
            member_dest_hash,
            inserted,
        } => NodeEvent::GroupMemberBlocked {
            group_id_hex: hex::encode(&group_id),
            member_dest_hash_hex: hex::encode(member_dest_hash),
            inserted,
        },
        CoreEvent::GroupMemberUnblocked {
            group_id,
            member_dest_hash,
            removed,
        } => NodeEvent::GroupMemberUnblocked {
            group_id_hex: hex::encode(&group_id),
            member_dest_hash_hex: hex::encode(member_dest_hash),
            removed,
        },
        CoreEvent::GroupMemberBlockedReject {
            group_id,
            member_dest_hash,
        } => NodeEvent::GroupMemberBlockedReject {
            group_id_hex: hex::encode(&group_id),
            member_dest_hash_hex: hex::encode(member_dest_hash),
        },
        CoreEvent::InviteTokenGenerated {
            group_id,
            inviter_key,
            token,
        } => NodeEvent::InviteTokenGenerated {
            group_id_hex: hex::encode(&group_id),
            inviter_key_hex: hex::encode(inviter_key),
            token_hex: hex::encode(token),
        },
        CoreEvent::QrInviteAccepted {
            group_id,
            scanner_dest_hash,
        } => NodeEvent::QrInviteAccepted {
            group_id_hex: hex::encode(&group_id),
            scanner_dest_hash_hex: hex::encode(scanner_dest_hash),
        },
        // `PKT-F10d` G1: flat view of `PropagationSyncStatus`. The status lines
        // are defined HERE and are a contract with Kotlin — do not change them
        // without fixing the UI.
        CoreEvent::PropagationSyncState { status } => {
            use min_node::PropagationSyncStatus as S;
            let (state, available, wanted, reason) = match status {
                S::NoNode { reason } => ("no_node", 0, 0, reason),
                S::Linking => ("linking", 0, 0, String::new()),
                S::Requested => ("requested", 0, 0, String::new()),
                S::Offered { available, wanted } => ("offered", available, wanted, String::new()),
                S::Failed { reason } => ("failed", 0, 0, reason),
            };
            NodeEvent::PropagationSyncState {
                state: state.to_string(),
                available,
                wanted,
                reason,
            }
        }
        CoreEvent::SessionDesyncDetected {
            peer_credential_pk,
            own_epoch,
            peer_epoch,
        } => NodeEvent::SessionDesyncDetected {
            peer_credential_pk_hex: hex::encode(peer_credential_pk),
            own_epoch,
            peer_epoch,
        },
        CoreEvent::PropagationNodeAnnounced {
            destination_hash,
            enabled,
            stamp_cost,
            name,
        } => NodeEvent::PropagationNodeAnnounced {
            destination_hash_hex: hex::encode(destination_hash),
            enabled,
            stamp_cost,
            name,
        },
    };
    Some(ev)
}

/// `PROP-ACK-MVP`: `convert_core_event` — acceptance of the FFI conversion directly, without
/// node_loop (the function is not `pub`, so the test lives inside the crate, like
/// `logcat_filter_tests` above, not in `tests/*` — an integration test cannot see a
/// private function, and making it public just for the test would be a wider diff
/// than needed).
#[cfg(test)]
mod convert_core_event_propagation_node_tests {
    use super::*;

    /// `CHANNEL-S4`: a catalog and a failed fetch reach the app;
    /// hosting events too.
    #[test]
    fn channel_discovery_events_reach_the_app() {
        let node = [0x22u8; ADDRESS_LEN];
        let fetched = convert_core_event(CoreEvent::ChannelCatalogFetched {
            node,
            channels: vec![node],
            rejected: 0,
        });
        assert!(matches!(fetched, Some(NodeEvent::ChannelDiscoveryChanged)));
        let failed = convert_core_event(CoreEvent::ChannelCatalogFailed {
            node,
            reason: "timeout".into(),
        });
        assert!(
            matches!(failed, Some(NodeEvent::ChannelDiscoveryFailed { reason }) if reason == "timeout")
        );
        let hosted = convert_core_event(CoreEvent::ChannelHosted {
            destination_hash: node,
        });
        assert!(
            matches!(hosted, Some(NodeEvent::ChannelHosted { channel_hex }) if channel_hex == hex::encode(node))
        );
    }

    #[test]
    fn pn_announce_converts_with_all_fields_and_hex_hash() {
        let destination_hash = [0x11u8; ADDRESS_LEN];
        let core = CoreEvent::PropagationNodeAnnounced {
            destination_hash,
            enabled: true,
            stamp_cost: 12,
            name: "min-relay-1".to_string(),
        };
        let ev = convert_core_event(core).expect("PropagationNodeAnnounced has an FFI mirror");
        match ev {
            NodeEvent::PropagationNodeAnnounced {
                destination_hash_hex,
                enabled,
                stamp_cost,
                name,
            } => {
                assert_eq!(destination_hash_hex, hex::encode(destination_hash));
                assert!(enabled);
                assert_eq!(stamp_cost, 12);
                assert_eq!(name, "min-relay-1");
            }
            other => panic!("expected PropagationNodeAnnounced, got {other:?}"),
        }
    }

    /// Counterfactual on the variant count: an ordinary `AnnounceReceived` (without
    /// a PN card, whose parsing lives in `min-node`, not here) must keep
    /// converting into ITS OWN variant, not into
    /// `PropagationNodeAnnounced` — the conversion is 1:1, and the new branch takes
    /// nothing away from its neighbour.
    #[test]
    fn announce_received_still_converts_to_its_own_variant() {
        let destination_hash = [0x22u8; ADDRESS_LEN];
        let core = CoreEvent::AnnounceReceived {
            destination_hash,
            identity_hash: None,
            app_data: Vec::new(),
        };
        let ev = convert_core_event(core).expect("AnnounceReceived has an FFI mirror");
        assert!(
            matches!(ev, NodeEvent::AnnounceReceived { .. }),
            "expected AnnounceReceived, got {ev:?}"
        );
    }

    /// The hint in a node's profile reaches Kotlin as the key
    /// hex plus a `host:port` it can put straight into the saved link.
    #[test]
    fn endpoint_hint_reaches_the_announce_event() {
        let hint = min_node::profile::EndpointHint {
            node_key: [0xab; 32],
            addr: "[2001:db8::1]:4242".parse().unwrap(),
        };
        let core = CoreEvent::AnnounceReceived {
            destination_hash: [0x22u8; ADDRESS_LEN],
            identity_hash: None,
            app_data: min_node::profile::encode_with_endpoint("node", "", None, Some(&hint)),
        };
        match convert_core_event(core) {
            Some(NodeEvent::AnnounceReceived { endpoint, .. }) => assert_eq!(
                endpoint,
                Some(EndpointHint {
                    node_key_hex: "ab".repeat(32),
                    addr: "[2001:db8::1]:4242".to_string(),
                })
            ),
            other => panic!("expected AnnounceReceived, got {other:?}"),
        }
    }
}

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
mod logcat_filter_tests {
    use super::*;

    /// `FFI-RELEASE-LOGS-TO-LOGCAT`: the release build puts no level at all into logcat.
    /// Both branches are checked explicitly — `cfg!(debug_assertions)`
    /// under `cargo test` is always `true`, so the inline `if` in
    /// `init_android_tracing` would be untestable by any host test.
    #[test]
    fn release_default_filter_is_off() {
        assert_eq!(
            android_log_filter_default(false),
            "off",
            "release default must silence logcat entirely"
        );
    }

    /// Scene check: the dev branch is NOT silenced — otherwise the test above would pass
    /// on a constant that is the same for both builds.
    #[test]
    fn dev_default_filter_keeps_discovery_diagnostics() {
        let dev = android_log_filter_default(true);
        assert!(
            dev.contains("min_transport=debug") && dev.contains("min_node=debug"),
            "dev default lost discovery diagnostics: {dev}"
        );
        assert_ne!(
            dev,
            android_log_filter_default(false),
            "branches must differ"
        );
    }
}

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
}

#[uniffi::export(async_runtime = "tokio")]
impl NodeApi {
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
        }
    }

    // ---- Identity (sync, Phase 1) ----

    /// Create an identity. SEC-17: `high_security=true` → 256-bit entropy
    /// (24 words, BIP39). `false` = 128-bit default (12 words, byte-identical to
    /// pre-SEC-17). Curve-bound seeds stay ≈128-bit — the gain in
    /// the floor of the backup leg arm-M' under Grover (2⁶⁴ → 2¹²⁸).
    pub fn identity_create(
        &self,
        name: String,
        force: bool,
        high_security: bool,
    ) -> Result<IdentityInfo, FfiError> {
        let path = self.identity_path(&name)?;
        let (id, phrase) = if high_security {
            PrivateIdentity::generate_with_mnemonic_hs()
        } else {
            PrivateIdentity::generate_with_mnemonic()
        };
        // TASK-273: what can refuse the seed is checked before the key is
        // written — a key on disk whose mnemonic was never shown has no backup.
        if self.dek_unlocked()?.is_some() && !force {
            let seed = self.seed_path(&name)?;
            if seed.exists() {
                return Err(FfiError::AlreadyExists(seed.display().to_string()));
            }
        }
        self.write_identity(&path, &id, force)?;
        // Persist the sealed entropy → the backup mnemonic can be shown again
        // (M4 / IdentityScreen "Show" / downstream #3). Only with
        // a device DEK: plaintext entropy at-rest is not allowed (honestly: without
        // a DEK the mnemonic is handed out only now and cannot be recovered again).
        if let Err(e) = self.write_sealed_entropy(&name, &phrase, force) {
            // An I/O failure past the checks: the key goes with it.
            if let Err(rm) = std::fs::remove_file(&path) {
                tracing::warn!(error = %rm, "identity_create: key left without its seed");
            }
            return Err(e);
        }
        build_identity_info(&name, &id, Some(phrase))
    }

    pub fn identity_load(&self, name: String) -> Result<IdentityInfo, FfiError> {
        let path = self.identity_path(&name)?;
        if !path.exists() {
            return Err(FfiError::NotFound(name));
        }
        let id = self.read_identity(&path)?;
        build_identity_info(&name, &id, None)
    }

    /// FT-4: rename an identity (`old_name` → `new_name`). The name is the primary
    /// key: the hashed stem of the file `<hashed_stem(name)>.{identity,seed}` and the directory
    /// of the store `<config_dir>/<name>/messages.db` are derived from the name. Sealed blob
    /// **name-agnostic** (the HKDF domain is the constant `ID_AT_REST_DOMAIN`, the name is not in
    /// AAD/KDF) — so this is a pure file-level rename, without decrypt/reseal.
    ///
    /// Portable artifacts: `.identity` + `.seed` (hashed stem) + the directory
    /// `<name>/` (messages.db, plaintext name; SEC-13 for the store directory — carry).
    ///
    /// CONTRACT (caller): there must be no active writer on
    /// `<old_name>/messages.db` — stop the node for this identity before the call.
    /// On one filesystem a directory rename is atomic and keeps the inode (an open fd
    /// of the node follows the move), but a repeated `open_store(old_name)` after
    /// the rename will recreate an empty stale directory — therefore after renaming the active
    /// identity the node restarts under the new name (Android side).
    ///
    /// Errors: `InvalidArgument` (bad name), `NotFound` (no `old_name`),
    /// `AlreadyExists` (the target `.identity`/directory is taken). A partial failure
    /// of the rename is rolled back best-effort (not a transaction, but without data loss
    /// on one filesystem).
    pub fn identity_rename(
        &self,
        old_name: String,
        new_name: String,
    ) -> Result<IdentityInfo, FfiError> {
        validate_identity_name(&old_name)?;
        validate_identity_name(&new_name)?;
        if old_name == new_name {
            return self.identity_load(new_name);
        }
        // Bring the legacy `{old}.identity`/`.seed` to the hashed stem, so that
        // the rename source matches identity_file_path(old).
        migrate_legacy_pair_if_needed(&self.config_dir, &old_name)?;

        let old_id = identity_file_path(&self.config_dir, &old_name)?;
        if !old_id.exists() {
            return Err(FfiError::NotFound(old_name));
        }
        let new_id = identity_file_path(&self.config_dir, &new_name)?;
        if new_id.exists() {
            return Err(FfiError::AlreadyExists(new_name));
        }
        let old_seed = seed_file_path(&self.config_dir, &old_name)?;
        let new_seed = seed_file_path(&self.config_dir, &new_name)?;
        let old_db_dir = self.config_dir.join(&old_name);
        let new_db_dir = self.config_dir.join(&new_name);
        if new_db_dir.exists() {
            return Err(FfiError::AlreadyExists(new_db_dir.display().to_string()));
        }

        let io = |e: std::io::Error| FfiError::Io(e.to_string());
        // 1) the identity file (presence marker) — first.
        std::fs::rename(&old_id, &new_id).map_err(io)?;
        // 2) seed (may be absent for a legacy/imported identity).
        if old_seed.exists() {
            if let Err(e) = std::fs::rename(&old_seed, &new_seed) {
                let _ = std::fs::rename(&new_id, &old_id); // rollback (1)
                return Err(FfiError::Io(e.to_string()));
            }
        }
        // 3) the messages.db directory (may be absent if the chat has not been opened yet).
        if old_db_dir.exists() {
            if let Err(e) = std::fs::rename(&old_db_dir, &new_db_dir) {
                if new_seed.exists() {
                    let _ = std::fs::rename(&new_seed, &old_seed); // rollback (2)
                }
                let _ = std::fs::rename(&new_id, &old_id); // rollback (1)
                return Err(FfiError::Io(e.to_string()));
            }
        }
        let id = self.read_identity(&new_id)?;
        build_identity_info(&new_name, &id, None)
    }

    /// Show the backup mnemonic again (the identity was created with model A and
    /// there is a device DEK). Legacy/imported (no `.seed`) → `NotFound`.
    /// FFI-exported (in the `#[uniffi::export]` impl next to identity_load).
    pub fn identity_mnemonic(&self, name: String) -> Result<String, FfiError> {
        let path = self.seed_path(&name)?;
        if !path.exists() {
            return Err(FfiError::NotFound(format!(
                "{name}: no recoverable mnemonic (legacy/imported identity)"
            )));
        }
        // SEC-9: dek_unlocked() — a short Mutex lock; locked ⇒ DekLocked.
        let dek = self
            .dek_unlocked()?
            .ok_or_else(|| FfiError::Identity("sealed mnemonic, but DEK not provided".into()))?;
        let buf = std::fs::read(&path).map_err(|e| FfiError::Io(e.to_string()))?;
        let entropy_bytes = unseal_file(
            &path,
            &buf,
            &dek,
            MNEMONIC_AT_REST_DOMAIN,
            MNEMONIC_AT_REST_PLACE,
        )?;
        // SEC-17: entropy of variable length (16 or 32). entropy_to_phrase
        // takes a slice — yields 12 or 24 words respectively.
        if entropy_bytes.len() != mnemonic::ENTROPY_LEN
            && entropy_bytes.len() != mnemonic::ENTROPY_LEN_HS
        {
            return Err(FfiError::Identity(format!(
                "sealed entropy bad len {} (expected 16 or 32)",
                entropy_bytes.len()
            )));
        }
        Ok(mnemonic::entropy_to_phrase(&entropy_bytes))
    }

    /// SEC-BLE: get the identity's public keys, separately (Ed25519 + X25519).
    /// The Kotlin BLE peripheral uses these 64 bytes in the AUTH_RESPONSE payload
    /// (sig(64) || ed_pub(32) || x25519_pub(32)). The identity is loaded from disk
    /// and unsealed with the device DEK exactly as in `identity_load`.
    pub fn identity_public_keys(&self, name: String) -> Result<IdentityPublicKeys, FfiError> {
        let path = self.identity_path(&name)?;
        if !path.exists() {
            return Err(FfiError::NotFound(name));
        }
        let id = self.read_identity(&path)?;
        let pub_id = id.public();
        Ok(IdentityPublicKeys {
            ed25519_pub: pub_id.sign_pub_bytes().to_vec(),
            x25519_pub: pub_id.encryption_pub_bytes().to_vec(),
        })
    }

    /// ONBOARD-1-NFC: assemble YOUR OWN contact card for a "hand to hand" carrier.
    ///
    /// It contains everything that an introduction is: the address, core keys, part A
    /// (the address becomes verifiable) and part B (an offline pre-key). Over
    /// the air this travels by three different paths and at different times — part B only
    /// from a LIVE peer; a carrier with no capacity ceiling has nothing to share out.
    ///
    /// `display_name` — an unverified UI label (like `name=` in the contact QR),
    /// truncated to 64 B at a character boundary. The card's bytes are NOT secret: this is
    /// public material, the same that goes out on a bundle request.
    ///
    /// The node is not needed for the call — the identity file and the offline-slot file are read.
    ///
    /// `PREKEY-ROTATION` S2: part B signs the current epoch of the node's own
    /// prekey slots (the store's sidecar). Missing slots are created here and
    /// the node loads them at boot; this call never rotates, because a running
    /// node holds the slots in RAM and rotates them itself.
    pub fn intro_card_export(
        &self,
        identity: String,
        display_name: String,
    ) -> Result<Vec<u8>, FfiError> {
        let path = self.identity_path(&identity)?;
        if !path.exists() {
            return Err(FfiError::NotFound(identity));
        }
        let id = self.read_identity(&path)?;
        let dest = Destination::single_input(&id.public(), LXMF_APP, LXMF_ASPECTS)
            .map_err(|e| FfiError::Identity(format!("lxmf destination: {e}")))?;
        let store = self.open_store(&identity)?;
        let now_secs = u64::try_from(current_time_ms() / 1000).unwrap_or(0);
        let spk = min_node::pq_bundle_session::load_own_prekeys(&store, now_secs)
            .map_err(|e| FfiError::Store(e.to_string()))?
            .current();
        Ok(min_node::pq_bundle_session::build_own_intro_card(
            &id,
            &dest,
            &spk,
            &display_name,
        ))
    }

    /// ONBOARD-1-NFC: accept a peer's card — verify it and put it into
    /// `known_destinations` together with the offline pre-key.
    ///
    /// A refusal (`InvalidArgument`) means "these bytes are not a card of THIS address"
    /// and writes nothing: both part A and part B are checked against the address BEFORE the write.
    /// The record is visible to the live node at once — it reads `known_destinations` on
    /// demand, rather than caching it at startup.
    ///
    /// Returns the peer's address (48 hex characters) and its unverified label.
    pub fn intro_card_import(
        &self,
        identity: String,
        card: Vec<u8>,
    ) -> Result<IntroCardPeer, FfiError> {
        let store = self.open_store(&identity)?;
        let bound =
            min_node::pq_bundle_session::bind_verified_intro_card(&card, &store, current_time_ms())
                .map_err(intro_card_error_to_ffi)?;
        Ok(IntroCardPeer {
            dest_hash_hex: hex::encode(bound.dest_hash),
            display_name: bound.display_name,
        })
    }

    /// SEC-BLE: sign the BLE-auth challenge with the identity's own Ed25519 part.
    ///
    /// `name` — the identity name (the same as in `start_ble`). `nonce` — the 32-byte
    /// challenge the peer sent in AUTH_CHALLENGE WRITE. Returns
    /// the 64-byte Ed25519 signature over the bound payload
    /// `BLE_AUTH_SIG_DOMAIN || own_ed_pub || own_x25519_pub || nonce`
    /// (see [`ble_auth_sig_payload`]); the same payload is rebuilt by the verifier
    /// from [`identity_verify_ble_auth`]. Binding the keys inside the signature closes
    /// a relay of another identity over the same channel.
    pub fn identity_sign_ble_auth(
        &self,
        name: String,
        nonce: Vec<u8>,
    ) -> Result<Vec<u8>, FfiError> {
        if nonce.len() != 32 {
            return Err(FfiError::InvalidArgument(format!(
                "nonce must be 32 bytes (got {})",
                nonce.len()
            )));
        }
        let path = self.identity_path(&name)?;
        if !path.exists() {
            return Err(FfiError::NotFound(name));
        }
        let id = self.read_identity(&path)?;
        let pub_id = id.public();
        let ed_pub = pub_id.sign_pub_bytes();
        let xk_pub = pub_id.encryption_pub_bytes();
        let payload = ble_auth_sig_payload(&ed_pub, &xk_pub, &nonce);
        Ok(id.sign(&payload).to_vec())
    }

    /// `BLE-AUTH-HASH-PQ-MISMATCH`: check the address declared by the peer against the key pair
    /// presented in `AUTH_RESPONSE`.
    ///
    /// **A method, not a free function next to [`identity_verify_ble_auth`],
    /// out of necessity:** the address can be checked only knowing the peer's ML-DSA key,
    /// and that lives in the store — together with the DEK and the identity name.
    ///
    /// The rule is the same as at the card layer (`handle_incoming_announce`), and this is
    /// not a coincidence but a decision: making BLE stricter than cards is no help —
    /// for an attacker, sending a card is enough to get the same entry in the path table,
    /// BLE is not needed for that. If we know the address's PQ-bound identity ⇒ we compute
    /// `SHA-256(x‖ed‖mldsa)[:ADDRESS_LEN]` from the PRESENTED pair and require
    /// a match. If we do not know it ⇒ [`BleIdentityBinding::UnknownPeer`], the peer goes
    /// on unverified, and the bundle (A4) will close the identity.
    ///
    /// The address is computed via `PublicIdentity::hash()`, not via its own `sha2` chain:
    /// a second copy of the address equation is how `BLE-AUTH-HASH-PQ-MISMATCH`
    /// arose (Kotlin computed `SHA256(x‖ed)`, class A1).
    ///
    /// The signature is NOT checked here — that is the step [`identity_verify_ble_auth`], and it is
    /// mandatory: without it the check says only "the address and keys are from one
    /// set", but not "the peer owns these keys".
    pub fn ble_identity_binding(
        &self,
        identity: String,
        claimed_dest_hash_hex: String,
        peer_ed25519_pub: Vec<u8>,
        peer_x25519_pub: Vec<u8>,
    ) -> Result<BleIdentityBinding, FfiError> {
        let claimed = parse_dest_hash(&claimed_dest_hash_hex)?;
        let ed = <[u8; 32]>::try_from(peer_ed25519_pub.as_slice()).map_err(|_| {
            FfiError::InvalidArgument(format!(
                "peer_ed25519_pub must be 32 bytes (got {})",
                peer_ed25519_pub.len()
            ))
        })?;
        let xk = <[u8; 32]>::try_from(peer_x25519_pub.as_slice()).map_err(|_| {
            FfiError::InvalidArgument(format!(
                "peer_x25519_pub must be 32 bytes (got {})",
                peer_x25519_pub.len()
            ))
        })?;

        let store = self.open_store(&identity)?;
        let Some(known) = min_node::pq_bundle_session::bound_identity_on_disk(&claimed, &store)
        else {
            return Ok(BleIdentityBinding::UnknownPeer);
        };
        // `bound_identity_on_disk` has already filtered by `is_pq_bound`, so
        // the branch is unreachable. But panicking in FFI on another crate's invariant
        // is not allowed, and "no key" honestly reads as "nothing to check against".
        let Some(mldsa) = known.mldsa_public() else {
            return Ok(BleIdentityBinding::UnknownPeer);
        };

        let core = min_identity::join_core_public(&xk, &ed);
        // Parsing the pair may fail (a non-canonical point) — this is also a substitution,
        // not "nothing to check against": the address is declared as a known one.
        let Ok(candidate) = PublicIdentity::from_core_and_mldsa(&core, mldsa) else {
            return Ok(BleIdentityBinding::Mismatch);
        };
        Ok(if candidate.hash() == claimed {
            BleIdentityBinding::Verified
        } else {
            BleIdentityBinding::Mismatch
        })
    }

    // ──────────────── ROSTER R-S3 — owner-managed channels/groups ────────────

    /// Create a new roster (owner = the current identity). Returns the hex id
    /// and the invite blob (caller → QR / share button). `name` is recorded
    /// sealed under the Tier-2 DEK (if set).
    pub fn roster_create(
        &self,
        identity: String,
        name: String,
        policy: FfiRosterPolicy,
    ) -> Result<RosterCreatedInfo, FfiError> {
        let priv_id = self.read_identity(&self.identity_path(&identity)?)?;
        let owner_id = priv_id.public_hybrid_bytes(); // S8c: 2016B hybrid
        let now_ms = current_time_ms();
        let store = self.open_store(&identity)?;
        let rust_policy = ffi_policy_to_rust(policy);
        let roster_id = store
            .roster_create(&owner_id, &name, rust_policy, now_ms)
            .map_err(|e| FfiError::Store(e.to_string()))?;
        let invite = roster_invite::sign_invite(&priv_id, &name, rust_policy, now_ms)
            .map_err(|e| FfiError::InvalidArgument(format!("invite encode: {e}")))?;
        Ok(RosterCreatedInfo {
            roster_id_hex: hex::encode(roster_id),
            invite_bytes: invite,
        })
    }

    /// Accept an invite (subscribe side): validates the owner's sig, stores
    /// the roster locally as `my_role=member` and `ONBOARD-3` — asks the owner
    /// to make it a member, returning that signature from the same invite to them.
    ///
    /// Without the second half the join is one-sided: the owner builds the post fan-out
    /// from `roster_list_members` of ITS OWN database, where the member who joined by link
    /// is absent — the channel is visible, there are no posts.
    ///
    /// The request is best-effort: the node may not be up, while we have already recorded
    /// the roster ourselves, and losing the record because of this is not allowed. A refusal goes
    /// to the log,
    /// the join stays `Ok`.
    ///
    /// PROD-ASYNC-BLOCKING-IO (C4): SQLite open/migrate + two queries —
    /// synchronous FS right on a tokio worker; we move it to the blocking pool with the same
    /// pattern as `roster_post`.
    pub async fn roster_accept(
        &self,
        identity: String,
        invite_bytes: Vec<u8>,
    ) -> Result<RosterInfo, FfiError> {
        let invite = roster_invite::parse_invite(&invite_bytes)
            .map_err(|e| FfiError::InvalidArgument(format!("invite parse: {e}")))?;
        let store_path = self.store_path(&identity)?;
        let dek = self.dek_unlocked()?;
        let now_ms = current_time_ms();
        let invite_sig = invite.invite_sig;
        let row = tokio::task::spawn_blocking(move || {
            let store = min_store::Store::open(&store_path, dek)
                .map_err(|e| FfiError::Store(e.to_string()))?;
            store
                .roster_join(
                    invite.roster_id,
                    &invite.owner_identity,
                    &invite.name,
                    invite.policy,
                    invite.created_at_ms,
                    now_ms,
                )
                .map_err(|e| FfiError::Store(e.to_string()))?;
            store
                .roster_get(&invite.roster_id)
                .map_err(|e| FfiError::Store(e.to_string()))?
                .ok_or_else(|| FfiError::Store("roster vanished after insert".into()))
        })
        .await
        .map_err(|e| FfiError::Io(format!("roster_accept join: {e}")))??;
        let info = row_to_info(&row)?;
        if let Err(e) = self
            .dispatch_command(CoreCommand::SendRosterJoin {
                roster_id_hex: info.roster_id_hex.clone(),
                invite_sig: invite_sig.to_vec(),
            })
            .await
        {
            tracing::warn!(
                error = ?e,
                roster = %info.roster_id_hex,
                "ONBOARD-3: join-request was not queued to the owner (roster written locally; the owner learns on the next join)",
            );
        }
        Ok(info)
    }

    /// All rosters of the current identity (owned + joined), DESC by `joined_at_ms`.
    pub fn roster_list(&self, identity: String) -> Result<Vec<RosterInfo>, FfiError> {
        let store = self.open_store(&identity)?;
        let rows = store
            .roster_list()
            .map_err(|e| FfiError::Store(e.to_string()))?;
        rows.iter().map(row_to_info).collect()
    }

    /// Members of the roster; the owner needs it for fan-out (C-S1), the member — for the UI.
    pub fn roster_members(
        &self,
        identity: String,
        roster_id_hex: String,
    ) -> Result<Vec<RosterMemberInfo>, FfiError> {
        let rid = parse_roster_id_hex(&roster_id_hex)?;
        let store = self.open_store(&identity)?;
        let members = store
            .roster_list_members(&rid)
            .map_err(|e| FfiError::Store(e.to_string()))?;
        members
            .into_iter()
            .map(|m| {
                Ok(RosterMemberInfo {
                    member_dest_hash_hex: lxmf_dest_hash_hex(&m.member_identity)?,
                    member_identity_hex: hex::encode(m.member_identity),
                    role: role_to_ffi(m.role),
                    added_at_ms: m.added_at_ms,
                })
            })
            .collect()
    }

    /// Add a member (owner/admin only — the UI checks permission;
    /// Rust itself does not know who the current user is). A duplicate `(roster, member)`
    /// silently ignored (idempotent via INSERT OR IGNORE).
    pub fn roster_add_member(
        &self,
        identity: String,
        roster_id_hex: String,
        member_identity_hex: String,
        role: FfiRosterRole,
    ) -> Result<(), FfiError> {
        let rid = parse_roster_id_hex(&roster_id_hex)?;
        let mid = parse_member_identity_hex(&member_identity_hex)?;
        let store = self.open_store(&identity)?;
        store
            .roster_add_member(&rid, &mid, ffi_role_to_rust(role), current_time_ms())
            .map_err(|e| FfiError::Store(e.to_string()))?;
        Ok(())
    }

    /// Remove a member.
    pub fn roster_remove_member(
        &self,
        identity: String,
        roster_id_hex: String,
        member_identity_hex: String,
    ) -> Result<(), FfiError> {
        let rid = parse_roster_id_hex(&roster_id_hex)?;
        let mid = parse_member_identity_hex(&member_identity_hex)?;
        let store = self.open_store(&identity)?;
        store
            .roster_remove_member(&rid, &mid)
            .map_err(|e| FfiError::Store(e.to_string()))?;
        Ok(())
    }

    /// Delete a roster (cascades to remove members). Owner-driven: for a channel =
    /// "close"; for a group the UI must first notify the members.
    pub fn roster_delete(&self, identity: String, roster_id_hex: String) -> Result<(), FfiError> {
        let rid = parse_roster_id_hex(&roster_id_hex)?;
        let store = self.open_store(&identity)?;
        store
            .roster_delete(&rid)
            .map_err(|e| FfiError::Store(e.to_string()))?;
        Ok(())
    }

    /// MSGR-CHANNEL C-S1: post to the roster on behalf of the owner. Fan-out:
    /// one LXMF per each member ≠ owner; each copy carries
    /// `fields[0xFD]["min:channel"]=roster_id_hex` (C-S2 on the receiver
    /// validates sender == owner and emits `ChannelPostReceived`).
    ///
    /// Any member can post (group); the owner-only channel restriction is removed.
    ///
    /// Returns [`RosterPostOutcome`]: `send_ids` (one per send,
    /// corr. with `SendReceipt`) + `skipped_members` (HUNT-C5: `member_identity_hex`
    /// of those for whom fan-out was not queued because of a Full buffer — the UI shows "to whom
    /// not delivered"). Empty roster ⇒ both empty. Total Full ⇒ `Err`.
    pub async fn roster_post(
        &self,
        identity: String,
        roster_id_hex: String,
        content: String,
    ) -> Result<RosterPostOutcome, FfiError> {
        let rid = parse_roster_id_hex(&roster_id_hex)?;
        // PROD-ASYNC-BLOCKING-IO (C4): identity-decrypt (argon2/AES class) +
        // SQLite open/migrate + roster_get — synchronous FS/SQLite right on
        // a tokio worker would starve the second worker (node_loop) on a cold
        // call. We move it to the blocking pool with the same pattern as `prepare_node`:
        // owned id_path/store_path/dek → a 'static closure, returning the ready
        // (PrivateIdentity, Store, RosterRow), then `.await`.
        let id_path = self.identity_path(&identity)?;
        let store_path = self.store_path(&identity)?;
        let dek = self.dek_unlocked()?;
        let roster_id_hex_err = roster_id_hex.clone();
        let (priv_id, store, row) = tokio::task::spawn_blocking(move || {
            let priv_id = Self::read_identity_with_dek(&id_path, dek)?;
            let store = min_store::Store::open(&store_path, dek)
                .map_err(|e| FfiError::Store(e.to_string()))?;
            let row = store
                .roster_get(&rid)
                .map_err(|e| FfiError::Store(e.to_string()))?
                .ok_or_else(|| FfiError::NotFound(format!("roster {roster_id_hex_err}")))?;
            Ok::<_, FfiError>((priv_id, store, row))
        })
        .await
        .map_err(|e| FfiError::Io(format!("roster_post join: {e}")))??;
        let copies =
            build_roster_post_commands(&store, &priv_id, &row, &rid, &roster_id_hex, &content)?;
        if copies.is_empty() {
            // Nobody to hand out to (a roster of just the owner) — the branch does not reach
            // the node,
            // and this is not a refusal.
            return Ok(RosterPostOutcome {
                send_ids: Vec::new(),
                skipped_members: Vec::new(),
            });
        }
        let mut send_ids = Vec::new();
        // HUNT-C5: `member_identity_hex` of members for whom fan-out was not queued
        // (Full buffer). Filled only on the owner path; handed to the UI.
        let mut skipped_members: Vec<String> = Vec::new();
        let guard = self.state.lock().await;
        let state = guard.as_ref().ok_or(FfiError::NotRunning)?;
        let total = copies.len();
        for (idx, copy) in copies.into_iter().enumerate() {
            // C5: we do NOT break the fan-out on the first `Full`. An early `?` would throw
            // the first `Full` outward, losing the already-accumulated send_ids →
            // the caller sees "post not sent" → retry → a repeated fan-out
            // to ALL → duplicates for members for whom it was already queued. Full →
            // warn + skip (without losing the delivered ones); Closed → NotRunning
            // (the node went down — a hard exit, a further fan-out is pointless).
            match state.commands_tx.try_send(copy.cmd) {
                Ok(()) => send_ids.push(copy.send_id),
                Err(mpsc::error::TrySendError::Closed(_)) => {
                    return Err(FfiError::NotRunning);
                }
                Err(mpsc::error::TrySendError::Full(_)) => {
                    // dest_hash (not the identity pubkey): the UI resolves the name via
                    // the contact store by dest_hash.
                    skipped_members.push(hex::encode(copy.dest_hash));
                    tracing::warn!(
                        member_idx = idx,
                        delivered = send_ids.len(),
                        total,
                        "roster_post fan-out: command buffer full, skipping member"
                    );
                }
            }
        }
        // C5: total failure (NOT ONE member was queued) →
        // a `Transport` error, so the caller knows (the node is overloaded, retry
        // later). Partial success → `Ok(outcome)`: the UI sees the delivered AND
        // `skipped_members` (HUNT-C5-residual: "to whom not delivered"), NOT
        // provoking a full retry fan-out (duplicates for the delivered ones).
        if send_ids.is_empty() && !skipped_members.is_empty() {
            return Err(FfiError::Transport(
                "command buffer full: no roster members enqueued".into(),
            ));
        }
        Ok(RosterPostOutcome {
            send_ids,
            skipped_members,
        })
    }

    /// R-S4: history load of the roster's posts. Sender-verified rows from
    /// `roster_posts` (sealed `content`); the UI calls it on mount of the screen
    /// RosterViewScreen to survive a restart.
    pub fn roster_posts(
        &self,
        identity: String,
        roster_id_hex: String,
        limit: u32,
    ) -> Result<Vec<ChannelPostInfo>, FfiError> {
        let rid = parse_roster_id_hex(&roster_id_hex)?;
        let store = self.open_store(&identity)?;
        let rows = store
            .roster_posts_list(&rid, limit as usize)
            .map_err(|e| FfiError::Store(e.to_string()))?;
        Ok(rows
            .into_iter()
            .map(|r| ChannelPostInfo {
                roster_id_hex: hex::encode(r.roster_id),
                source_hash_hex: hex::encode(r.source_hash),
                content: String::from_utf8_lossy(&r.content).into_owned(),
                lxmf_timestamp_f64: r.lxmf_timestamp_f64,
                received_at_ms: r.received_at_ms,
                pending: r.pending_send_id.is_some(),
            })
            .collect())
    }

    /// `CHANNEL-S4`: the channels this node found, the most
    /// recently heard first. Whether one is a stranger is the app's call,
    /// against its contacts.
    pub fn channels_discovered(
        &self,
        identity: String,
    ) -> Result<Vec<DiscoveredChannelInfo>, FfiError> {
        let store = self.open_store(&identity)?;
        let rows = store
            .channel_discovered_list()
            .map_err(|e| FfiError::Store(e.to_string()))?;
        Ok(rows
            .into_iter()
            .map(|r| DiscoveredChannelInfo {
                channel_hex: hex::encode(r.channel),
                is_private: min_node::channel_card::ChannelKind::from_byte(r.kind)
                    == Some(min_node::channel_card::ChannelKind::Private),
                card_hash_hex: hex::encode(r.card_hash),
                name: r.name,
                introduced: r.introduced,
                heard_at_ms: r.heard_at_ms,
                has_card: r.card.is_some(),
                owner_lxmf_hex: r.owner_lxmf.map(hex::encode),
            })
            .collect())
    }

    /// `CHANNEL-S4`: a channel handed over by a link or QR
    /// (`min://channel?a=&c=`). It is recorded as introduced — never a
    /// stranger — and its card is fetched once an announce gave a path.
    pub async fn channel_introduce(
        &self,
        identity: String,
        channel_hex: String,
        card_hash_hex: String,
    ) -> Result<(), FfiError> {
        let channel = parse_dest_hash(&channel_hex)?;
        let card_hash = parse_card_hash(&card_hash_hex)?;
        let now_ms = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_millis() as i64);
        self.open_store(&identity)?
            .channel_discovered_introduce(
                &channel,
                min_node::channel_card::ChannelKind::Public.to_byte(),
                &card_hash,
                now_ms,
            )
            .map_err(|e| FfiError::Store(e.to_string()))?;
        self.channel_fetch_card(channel_hex, card_hash_hex).await
    }

    /// `CHANNEL-S4`: fetch and verify the card a found channel points at.
    /// Answered by `ChannelDiscoveryChanged` or `ChannelDiscoveryFailed`.
    pub async fn channel_fetch_card(
        &self,
        channel_hex: String,
        card_hash_hex: String,
    ) -> Result<(), FfiError> {
        let destination_hash = parse_dest_hash(&channel_hex)?;
        let card_hash = parse_card_hash(&card_hash_hex)?;
        self.dispatch_command(CoreCommand::FetchChannelCard {
            destination_hash,
            card_hash,
        })
        .await
    }

    /// `CHANNEL-S4`: ask a propagation node (its `lxmf.propagation` hex) for
    /// the channels it archives. Answered by `ChannelDiscoveryChanged` or
    /// `ChannelDiscoveryFailed`.
    pub async fn channel_fetch_catalog(&self, node_hex: String) -> Result<(), FfiError> {
        let node = parse_dest_hash(&node_hex)?;
        self.dispatch_command(CoreCommand::FetchChannelCatalog { node })
            .await
    }

    /// A-S4-group-wire S3 (D4): the owner blocks an author in the channel (per-roster
    /// moderation). `author_ed25519_hex` = 64-hex Ed25519 verifying key
    /// (rel_from in roster-view). The node applies the block check on re-fan-out —
    /// a blocked author is no longer relayed to members. Idempotent.
    pub fn roster_block_author(
        &self,
        identity: String,
        roster_id_hex: String,
        author_ed25519_hex: String,
    ) -> Result<(), FfiError> {
        let rid = parse_roster_id_hex(&roster_id_hex)?;
        let blocked = parse_ed25519_hex(&author_ed25519_hex)?;
        let store = self.open_store(&identity)?;
        store
            .roster_block_author(&rid, &blocked, current_time_ms())
            .map_err(|e| FfiError::Store(e.to_string()))
    }

    /// A-S4-group-wire S3: lift the author block (idempotent — lifting
    /// a non-existent block is not an error).
    pub fn roster_unblock_author(
        &self,
        identity: String,
        roster_id_hex: String,
        author_ed25519_hex: String,
    ) -> Result<(), FfiError> {
        let rid = parse_roster_id_hex(&roster_id_hex)?;
        let blocked = parse_ed25519_hex(&author_ed25519_hex)?;
        let store = self.open_store(&identity)?;
        store
            .roster_unblock_author(&rid, &blocked)
            .map(|_| ())
            .map_err(|e| FfiError::Store(e.to_string()))
    }

    /// A-S4-group-wire S3: list of blocked authors (64-hex Ed25519),
    /// newest first — for the channel's UI moderation.
    pub fn roster_blocked_authors(
        &self,
        identity: String,
        roster_id_hex: String,
    ) -> Result<Vec<String>, FfiError> {
        let rid = parse_roster_id_hex(&roster_id_hex)?;
        let store = self.open_store(&identity)?;
        let rows = store
            .roster_blocked_list(&rid)
            .map_err(|e| FfiError::Store(e.to_string()))?;
        Ok(rows.into_iter().map(hex::encode).collect())
    }

    /// Generate a fresh invite blob for an already-owned roster (for repeated
    /// distribution). Requires the current identity to be the owner — otherwise
    /// `InvalidArgument`.
    pub fn roster_share(
        &self,
        identity: String,
        roster_id_hex: String,
    ) -> Result<Vec<u8>, FfiError> {
        let rid = parse_roster_id_hex(&roster_id_hex)?;
        let priv_id = self.read_identity(&self.identity_path(&identity)?)?;
        let owner_id = priv_id.public_hybrid_bytes(); // S8c: 2016B hybrid
        let store = self.open_store(&identity)?;
        let row = store
            .roster_get(&rid)
            .map_err(|e| FfiError::Store(e.to_string()))?
            .ok_or_else(|| FfiError::NotFound(format!("roster {roster_id_hex}")))?;
        if row.owner_identity != owner_id {
            return Err(FfiError::InvalidArgument(
                "only roster owner can issue invites".into(),
            ));
        }
        roster_invite::sign_invite(&priv_id, &row.name, row.policy, row.created_at_ms)
            .map_err(|e| FfiError::InvalidArgument(format!("invite encode: {e}")))
    }

    /// Unit 12 ("Favourites"): save a note to yourself. The row goes into
    /// `outbox` with status `local` and the address of ITS OWN LXMF delivery, so
    /// "Favourites" is an ordinary 1:1 chat for `history`/`search_messages`, not
    /// a fourth feed entity and not a new table.
    ///
    /// The store-direct path, like `history`: **the node loop is not needed**. This is not
    /// a convenience but a requirement — the note must be saved on a disabled
    /// transport, otherwise it would inherit `SEND-WITHOUT-TRANSPORT-NOT-PERSISTED`
    /// (without a single enabled transport the node does not start, and the write via
    /// `dispatch_command` does not reach the DB at all).
    ///
    /// Returns the note's `send_id` — by it the note is later deleted
    /// [`Self::saved_delete`].
    pub fn saved_add(&self, identity: String, text: String) -> Result<String, FfiError> {
        if text.trim().is_empty() {
            return Err(FfiError::InvalidArgument("empty note".into()));
        }
        let me = self.saved_dest_hash(&identity)?;
        let store_path = self.store_path(&identity)?;
        let store = min_store::Store::open(&store_path, self.dek_unlocked()?)
            .map_err(|e| FfiError::Store(e.to_string()))?;
        let send_id = format!("note-{}", generate_send_id());
        let now_ms = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_millis() as i64)
            .unwrap_or(0);
        store
            .outbox_insert_local_note(&send_id, me, text.as_bytes(), now_ms)
            .map_err(|e| FfiError::Store(e.to_string()))?;
        Ok(send_id)
    }

    /// Unit 12: delete a note by `send_id`. `false` = there is no such note
    /// (including when `send_id` points to a real message — the gate
    /// `status = 'local'` sits in the DELETE itself, not here).
    pub fn saved_delete(&self, identity: String, send_id: String) -> Result<bool, FfiError> {
        let store_path = self.store_path(&identity)?;
        let store = min_store::Store::open(&store_path, self.dek_unlocked()?)
            .map_err(|e| FfiError::Store(e.to_string()))?;
        store
            .outbox_delete_local(&send_id)
            .map_err(|e| FfiError::Store(e.to_string()))
    }

    /// Unit 12: the "Favourites" chat address = the own LXMF delivery address.
    /// The same one that `identity_load().destination_hash_hex` returns — and
    /// this is frozen by a test: if they diverged, the notes would go to a chat that is
    /// not on the screen.
    pub fn saved_chat_hash(&self, identity: String) -> Result<String, FfiError> {
        Ok(hex::encode(self.saved_dest_hash(&identity)?))
    }

    /// `ONBOARD-PQ-BOUND-NOT-IN-UI`: PQ binding of a single peer.
    ///
    /// Read-only path: the live node is NOT needed, the answer lies entirely in
    /// `known_destinations` (`KnownDest::is_pq_bound` distinguishes
    /// `HYBRID_PUBLIC_LEN` from `CORE_PUBLIC_LEN`), and a third state is given by
    /// the absence of a row. Synchronous — this is a store read, not a command to the node.
    pub fn pq_binding(
        &self,
        identity: String,
        peer_hash_hex: String,
    ) -> Result<PqBinding, FfiError> {
        let peer_hash = parse_dest_hash(&peer_hash_hex)?;
        let store = self.open_store(&identity)?;
        binding_of(&store, peer_hash).map_err(|e| FfiError::Store(e.to_string()))
    }

    /// Batch variant of [`Self::pq_binding`] for a list of contacts: one
    /// trip through FFI and ONE opening of the store for the whole list instead of
    /// opening per row.
    ///
    /// **The order of the response matches the order of the input, the length matches.**
    /// An unknown peer gives [`PqBinding::Unknown`], not a skip: a skip would
    /// shift the indices, and the UI would silently attribute the state to a neighbouring row.
    ///
    /// Malformed hex is an error of the CALLER, not an "unknown peer", so
    /// the method refuses as a whole rather than substituting `Unknown`: the substitution
    /// would hide a typo in the UI code under the guise of a legitimate state.
    pub fn pq_bindings(
        &self,
        identity: String,
        peer_hash_hexes: Vec<String>,
    ) -> Result<Vec<PqBinding>, FfiError> {
        let hashes: Vec<[u8; ADDRESS_LEN]> = peer_hash_hexes
            .iter()
            .map(|h| parse_dest_hash(h))
            .collect::<Result<_, _>>()?;
        let store = self.open_store(&identity)?;
        hashes
            .into_iter()
            .map(|h| binding_of(&store, h).map_err(|e| FfiError::Store(e.to_string())))
            .collect()
    }

    /// Rebuild the chat history from the on-device `messages.db`. The node loop does NOT
    /// have to be running — read-only path, it opens the Store directly. `limit` —
    /// a cap per table (inbox/outbox) separately. Returns a flat
    /// list sorted by `timestamp_ms` ASC; Android groups by
    /// `peer_hash_hex`. Empty/nonexistent store → `Ok(vec![])`.
    pub fn history(&self, identity: String, limit: u32) -> Result<Vec<HistoryItem>, FfiError> {
        let store_path = self.store_path(&identity)?;
        let store = min_store::Store::open(&store_path, self.dek_unlocked()?)
            .map_err(|e| FfiError::Store(e.to_string()))?;
        let n = limit as usize;
        let mut items: Vec<HistoryItem> = Vec::new();

        for e in store
            .inbox_list_lite(n)
            .map_err(|e| FfiError::Store(e.to_string()))?
        {
            items.push(HistoryItem {
                peer_hash_hex: hex::encode(e.from_hash),
                mine: false,
                text: String::from_utf8_lossy(&e.content).into_owned(),
                title: e.title.map(|t| String::from_utf8_lossy(&t).into_owned()),
                timestamp_ms: e.received_at_ms,
                status: MsgStatus::Delivered,
                send_id: None,
                verified: true,
                read: e.read,
                reply_quote: e
                    .reply_quote
                    .map(|q| String::from_utf8_lossy(&q).into_owned()),
                read_at_ms: None,
                lxmf_timestamp_f64: e.lxmf_timestamp_f64,
                reaction_mine_emoji: e.reaction_mine_emoji,
                reaction_theirs_emoji: e.reaction_theirs_emoji,
                edit_content: e
                    .edit_content
                    .map(|c| String::from_utf8_lossy(&c).into_owned()),
                edit_at_ms: e.edit_at_ms,
                deleted_at_ms: e.deleted_at_ms,
                // PROD-ANDROID-ATTACH-RAM: only metadata + size; bytes
                // are loaded lazily via attachment_for (lite-list without blob).
                image_type: e.image_type,
                file_name: e
                    .file_name
                    .map(|n| String::from_utf8_lossy(&n).into_owned()),
                image_size: e.image_size,
                file_size: e.file_size,
            });
        }
        for e in store
            .outbox_list_lite(n)
            .map_err(|e| FfiError::Store(e.to_string()))?
        {
            // outbox_list already filters content IS NOT NULL.
            let content = e.content.unwrap_or_default();
            items.push(HistoryItem {
                peer_hash_hex: hex::encode(e.dest_hash),
                mine: true,
                text: String::from_utf8_lossy(&content).into_owned(),
                title: e.title.map(|t| String::from_utf8_lossy(&t).into_owned()),
                timestamp_ms: e.created_at_ms,
                status: map_status(e.status, e.waiting_peer_since_ms),
                send_id: e.send_id,
                verified: true,
                read: true,
                reply_quote: e
                    .reply_quote
                    .map(|q| String::from_utf8_lossy(&q).into_owned()),
                read_at_ms: e.read_at_ms,
                lxmf_timestamp_f64: e.lxmf_timestamp_f64,
                reaction_mine_emoji: e.reaction_mine_emoji,
                reaction_theirs_emoji: e.reaction_theirs_emoji,
                edit_content: e
                    .edit_content
                    .map(|c| String::from_utf8_lossy(&c).into_owned()),
                edit_at_ms: e.edit_at_ms,
                deleted_at_ms: e.deleted_at_ms,
                // PROD-ANDROID-ATTACH-RAM: only metadata + size; bytes
                // are loaded lazily via attachment_for (lite-list without blob).
                image_type: e.image_type,
                file_name: e
                    .file_name
                    .map(|n| String::from_utf8_lossy(&n).into_owned()),
                image_size: e.image_size,
                file_size: e.file_size,
            });
        }
        items.sort_by_key(|i| i.timestamp_ms);
        Ok(items)
    }

    /// MSGR-SEARCH: global substring (case-insensitive) search over the bodies
    /// of messages in all 1:1 chats. Read-only path like `history()` — it opens the
    /// Store directly, the node loop is not needed. Decode-on-query over Tier-2 sealed
    /// (decryption at the moment of the query). `limit` — the maximum number of matches; an empty
    /// query → `Ok(vec![])`. Returns the freshest first. On a locked Store
    /// (`SEC-9`) it returns `FfiError::Store` (the search is honestly refused, without plaintext).
    pub fn search_messages(
        &self,
        identity: String,
        query: String,
        limit: u32,
    ) -> Result<Vec<SearchHit>, FfiError> {
        let store_path = self.store_path(&identity)?;
        let store = min_store::Store::open(&store_path, self.dek_unlocked()?)
            .map_err(|e| FfiError::Store(e.to_string()))?;
        let hits = store
            .search_messages(&query, limit as usize)
            .map_err(|e| FfiError::Store(e.to_string()))?;
        Ok(hits
            .into_iter()
            .map(|h| SearchHit {
                peer_hash_hex: hex::encode(h.peer_hash),
                mine: h.mine,
                text: String::from_utf8_lossy(&h.text).into_owned(),
                timestamp_ms: h.timestamp_ms,
                lxmf_timestamp_f64: h.lxmf_timestamp_f64,
            })
            .collect())
    }

    /// Unit 13: the same search, but INSIDE one chat. The narrowing is done by the Store
    /// (before the cut by `limit`) — filtering the global result on the
    /// UI side is not allowed: `limit` cuts it by time across all chats, and the match of the
    /// needed chat disappears as soon as a neighbouring chat fills `limit` with fresh entries
    /// (measurement `arm_before_narrowing_outside_loses_the_chat` in min-store).
    /// `peer_hash_hex` — the same chat key as for `history()`.
    pub fn search_messages_in_chat(
        &self,
        identity: String,
        peer_hash_hex: String,
        query: String,
        limit: u32,
    ) -> Result<Vec<SearchHit>, FfiError> {
        let peer = parse_dest_hash(&peer_hash_hex)?;
        let store_path = self.store_path(&identity)?;
        let store = min_store::Store::open(&store_path, self.dek_unlocked()?)
            .map_err(|e| FfiError::Store(e.to_string()))?;
        let hits = store
            .search_messages_in_chat(peer, &query, limit as usize)
            .map_err(|e| FfiError::Store(e.to_string()))?;
        Ok(hits
            .into_iter()
            .map(|h| SearchHit {
                peer_hash_hex: hex::encode(h.peer_hash),
                mine: h.mine,
                text: String::from_utf8_lossy(&h.text).into_owned(),
                timestamp_ms: h.timestamp_ms,
                lxmf_timestamp_f64: h.lxmf_timestamp_f64,
            })
            .collect())
    }

    /// PROD-ANDROID-ATTACH-RAM: lazily load the bytes of the attachment of ONE row of
    /// the history by `(peer_hash_hex, mine, lxmf_ts_f64)`. `mine=true` → outbox,
    /// otherwise inbox (resolver `(dest/from_hash, lxmf_timestamp_f64)` — the same
    /// as for edit/react). `Ok(None)` if the row is absent (pre-v17 / NULL lxmf_ts).
    /// The UI calls this off-Main when rendering a picture / ▶voice (PROD-ANDROID-CONC).
    pub fn attachment_for(
        &self,
        identity: String,
        peer_hash_hex: String,
        mine: bool,
        lxmf_ts_f64: f64,
    ) -> Result<Option<AttachmentBlob>, FfiError> {
        let peer_hash = parse_dest_hash(&peer_hash_hex)?;
        let store_path = self.store_path(&identity)?;
        let store = min_store::Store::open(&store_path, self.dek_unlocked()?)
            .map_err(|e| FfiError::Store(e.to_string()))?;
        let row = if mine {
            store.outbox_get_attachment(peer_hash, lxmf_ts_f64)
        } else {
            store.inbox_get_attachment(peer_hash, lxmf_ts_f64)
        }
        .map_err(|e| FfiError::Store(e.to_string()))?;
        Ok(row.map(|a| AttachmentBlob {
            image_bytes: a.image_bytes,
            image_type: a.image_type,
            file_name: a
                .file_name
                .map(|n| String::from_utf8_lossy(&n).into_owned()),
            file_bytes: a.file_bytes,
        }))
    }

    /// F5-group-history-ffi: history of application messages of a group from the
    /// on-device `messages.db` (mirror of [`Self::history`] for 1:1 chats). The node
    /// loop does NOT have to run — read-only path. Returns the rows
    /// sorted by `ts_ms` ASC (incoming + outgoing mixed in the
    /// order they appeared). Empty/nonexistent store → `Ok(vec![])`.
    pub fn group_history(
        &self,
        identity: String,
        group_id_hex: String,
        limit: u32,
    ) -> Result<Vec<GroupHistoryItem>, FfiError> {
        let group_id = hex::decode(&group_id_hex)
            .map_err(|e| FfiError::InvalidArgument(format!("group_id hex: {e}")))?;
        let store_path = self.store_path(&identity)?;
        let store = min_store::Store::open(&store_path, self.dek_unlocked()?)
            .map_err(|e| FfiError::Store(e.to_string()))?;
        let entries = store
            .group_history(&group_id, limit as i64)
            .map_err(|e| FfiError::Store(e.to_string()))?;
        let items: Vec<GroupHistoryItem> = entries
            .into_iter()
            .map(|e| GroupHistoryItem {
                group_id_hex: hex::encode(&e.group_id),
                sender_hex: hex::encode(e.sender),
                mine: e.mine,
                text: String::from_utf8_lossy(&e.plaintext).into_owned(),
                ts_ms: e.ts_ms,
                pending: e.pending_send_id.is_some(),
            })
            .collect();
        Ok(items)
    }

    // ---- Lifecycle (async, Phase 2) ----

    /// Start a TCP-listener node. `addr` — `host:port`, `port=0` = ephemeral.
    /// Returns the actual local address (important with `:0` for tests).
    pub async fn start_listen(
        &self,
        identity: String,
        addr: String,
        aspect: String,
    ) -> Result<String, FfiError> {
        // Hold the guard through the whole body — without this there is a TOCTOU between
        // check and spawn.
        let mut guard = self.state.lock().await;
        if guard.is_some() {
            return Err(FfiError::AlreadyRunning);
        }

        // PROD-ASYNC-BLOCKING-IO: blocking read_identity+Store::open+load_config
        // moved into spawn_blocking (the worker does not starve; guard intact = TOCTOU).
        let (me, store, config) = self.prepare_node(&identity).await?;
        let aspect_refs: Vec<&str> = vec![aspect.as_str()];
        let my_lxmf_dest = Destination::single_input(&me.public(), LXMF_APP, &aspect_refs)
            .map_err(|e| FfiError::Identity(e.to_string()))?;
        let ifac = config
            .resolve_ifac()
            .map_err(|e| FfiError::Transport(format!("IFAC: {e}")))?;
        let server = min_transport::tcp_server::serve(&addr, ifac)
            .await
            .map_err(|e| FfiError::Transport(e.to_string()))?;
        let local_addr = server.local_addr.to_string();

        let transport = MultiTransport::new(vec![Iface::Server(server)]);
        self.finalize_start(
            &mut guard,
            identity,
            me,
            my_lxmf_dest,
            store,
            config,
            transport,
            None,
        )
        .await?;
        Ok(local_addr)
    }

    /// Start a TCP-client node: connect to a remote persistent listener.
    /// `peer_addr` — `host:port` of the known server. Returns the actual
    /// peer address (after DNS resolve, important for tests with loopback `:0`).
    pub async fn start_client(
        &self,
        identity: String,
        peer_addr: String,
        aspect: String,
    ) -> Result<String, FfiError> {
        let mut guard = self.state.lock().await;
        if guard.is_some() {
            return Err(FfiError::AlreadyRunning);
        }

        // PROD-ASYNC-BLOCKING-IO: blocking read_identity+Store::open+load_config
        // moved into spawn_blocking (the worker does not starve; guard intact = TOCTOU).
        let (me, store, config) = self.prepare_node(&identity).await?;
        let aspect_refs: Vec<&str> = vec![aspect.as_str()];
        let my_lxmf_dest = Destination::single_input(&me.public(), LXMF_APP, &aspect_refs)
            .map_err(|e| FfiError::Identity(e.to_string()))?;
        let ifac = config
            .resolve_ifac()
            .map_err(|e| FfiError::Transport(format!("IFAC: {e}")))?;
        let client = min_transport::tcp_client::connect_persistent(&peer_addr, ifac)
            .await
            .map_err(|e| FfiError::Transport(e.to_string()))?;
        let resolved_peer = client.peer_addr().to_string();

        let transport = MultiTransport::new(vec![Iface::Client(client)]);
        self.finalize_start(
            &mut guard,
            identity,
            me,
            my_lxmf_dest,
            store,
            config,
            transport,
            None,
        )
        .await?;
        Ok(resolved_peer)
    }

    /// Step 6 S3: start the node on top of the BLE transport. The BLE radio lives
    /// on the Kotlin side — Rust does not open sockets.
    /// Transport = [`start_ble_transport`].
    ///
    /// Kotlin after `start_ble`: advertises its own identity (returns
    /// `ble://<hex>`, ADDRESS_LEN bytes), on connect → [`Self::ble_peer_connected`], raw
    /// GATT notifications → [`Self::ingest_ble_chunk`], and outgoing ones are pulled by
    /// long-poll [`Self::recv_ble_outbound`] and written via GATT.
    pub async fn start_ble(&self, identity: String, aspect: String) -> Result<String, FfiError> {
        let mut guard = self.state.lock().await;
        if guard.is_some() {
            return Err(FfiError::AlreadyRunning);
        }

        // PROD-ASYNC-BLOCKING-IO: blocking prep moved into spawn_blocking.
        let (me, store, config) = self.prepare_node(&identity).await?;
        let aspect_refs: Vec<&str> = vec![aspect.as_str()];
        let my_lxmf_dest = Destination::single_input(&me.public(), LXMF_APP, &aspect_refs)
            .map_err(|e| FfiError::Identity(e.to_string()))?;
        let own_id_hex = hex::encode(me.public().hash());

        let (handle, port) = start_ble_transport();

        let transport = MultiTransport::new(vec![Iface::Ble(handle)]);
        self.finalize_start(
            &mut guard,
            identity,
            me,
            my_lxmf_dest,
            store,
            config,
            transport,
            Some(port),
        )
        .await?;
        Ok(format!("ble://{own_id_hex}"))
    }

    /// ANDROID-TCP-CLIENT (additive): start the node with an ARBITRARY combination of
    /// transports in ONE `node_loop` — TCP-client `and` Wi-Fi(AutoInterface) `and`
    /// BLE at the same time (`MultiTransport[Iface::Client?, Iface::Auto?, Iface::Ble?]`).
    /// Removes the mutual exclusion TCP↔Wi-Fi/BLE: connecting to a fixed node no longer
    /// shuts down the local mesh — a packet from any iface is relayed to the others (G9
    /// anti-loop).
    ///
    /// Generalizes [`start_client`]/[`start_ble`]:
    /// `tcp_peers`/`wifi`/`ble` are independent. `wifi=true` requires `device` (interface
    /// name). The fallible halves (TCP connect, Wi-Fi link-local) start
    /// BEFORE the infallible BLE — an error does not leave a half-started node_loop.
    /// An empty combination (all false, no live server) = `InvalidArgument` (the off-
    /// branch Kotlin does not call the FFI at all). Returns `ble://<hex>` (ADDRESS_LEN bytes):
    /// Kotlin `spawnBleRadio` uses it only when `ble`.
    ///
    /// Several servers, all work in parallel; how each one
    /// connects and why an unavailable one does not break the start — [`connect_tcp_peer`].
    ///
    /// NET-RENDEZVOUS item 3: [`TcpPeer::expect_id_hex`] — `id=` from the link `min://node?…`
    /// (Kotlin `NodeUri.id`), if it was given. Fail-closed, the same
    /// mechanism as `min-cli run --expect-id`
    /// (`resolve_via_path_request_with_retries`, [`min_node::pathfinder`]):
    /// the address is checked against part A of the PQ bundle over the Link (TASK-207), so
    /// a MITM who substituted the IP without private keys cannot forge the address.
    ///
    /// Hook point: `Iface::Client` wraps [`TcpClientHandle`] (a connection with a
    /// background handler task inside), not `TcpAnnounceClient` — which
    /// `resolve_via_path_request_with_retries` cannot control (it needs a
    /// `&mut TcpAnnounceClient` with direct `send`/`recv`). Therefore the check goes through a
    /// SEPARATE short-lived `TcpAnnounceClient` probe BEFORE
    /// `connect_supervised`: if not confirmed within [`NODE_ID_VERIFY_TIMEOUT`] —
    /// the probe closes, `connect_supervised` is not called at all, and the error is
    /// returned earlier than [`Self::finalize_start`] — by the same route that
    /// the fallible halves of TCP/Wi-Fi already use (see above): no half-started
    /// `node_loop` is left behind.
    ///
    /// [`start_client`]: NodeApi::start_client
    /// [`start_ble`]: NodeApi::start_ble
    /// [`TcpClientHandle`]: min_transport::tcp_client::TcpClientHandle
    #[allow(clippy::too_many_arguments)]
    pub async fn start_combined(
        &self,
        identity: String,
        tcp_peers: Vec<TcpPeer>,
        wifi: bool,
        ble: bool,
        device: Option<String>,
        aspect: String,
    ) -> Result<String, FfiError> {
        use min_transport::auto_iface::{
            discovery_config_for, find_link_local, start_auto_interface,
        };

        let mut guard = self.state.lock().await;
        if guard.is_some() {
            return Err(FfiError::AlreadyRunning);
        }

        // PROD-ASYNC-BLOCKING-IO: blocking prep moved into spawn_blocking.
        let (me, store, config) = self.prepare_node(&identity).await?;
        let aspect_refs: Vec<&str> = vec![aspect.as_str()];
        let my_lxmf_dest = Destination::single_input(&me.public(), LXMF_APP, &aspect_refs)
            .map_err(|e| FfiError::Identity(e.to_string()))?;
        let own_id_hex = hex::encode(me.public().hash());

        // Assemble the ifaces conditionally. Order: fallible (TCP connect, Wi-Fi
        // link-local) BEFORE the infallible BLE — an early Err does not leak a dangling port.
        let mut ifaces: Vec<Iface> = Vec::new();

        for peer in &tcp_peers {
            if let Some(client) = connect_tcp_peer(peer, &config).await? {
                ifaces.push(Iface::Client(client));
            }
        }

        if wifi {
            let device = device.as_deref().ok_or_else(|| {
                FfiError::InvalidArgument("start_combined: wifi=true requires device".into())
            })?;
            let (own_addr, ifindex) = find_link_local(device)
                .map_err(|e| FfiError::Transport(format!("link-local on {device}: {e}")))?;
            // `AUTOIFACE-GROUP-ID-NOT-CONFIGURABLE`: the group from `[auto_iface]`.
            let cfg = discovery_config_for(
                &config.auto_iface_group_id(),
                device.to_string(),
                ifindex,
                own_addr,
            );
            let ifac = config
                .resolve_ifac()
                .map_err(|e| FfiError::Transport(format!("IFAC: {e}")))?;
            // `IFACE-AUTO-SINGLE-INTERFACE-ONLY`: `start_auto_interface` takes
            // `Vec<DiscoveryConfig>`, but `device` here is ALWAYS explicit (see the guard
            // above) — auto-detection of all suitable ones, unlike `run_auto`
            // (min-cli), is not part of this path: the FFI caller (Android UI)
            // names the interface itself, and one explicit `cfg` remains one.
            let handle = start_auto_interface(vec![cfg], ifac)
                .map_err(|e| FfiError::Transport(format!("start_auto_interface: {e}")))?;
            ifaces.push(Iface::Auto(handle));
        }

        // BLE (infallible) — last, so that the port is created only on success.
        let ble_port = if ble {
            let (handle, port) = start_ble_transport();
            ifaces.push(Iface::Ble(handle));
            Some(port)
        } else {
            None
        };

        if ifaces.is_empty() {
            return Err(FfiError::InvalidArgument(
                "start_combined: no transport selected".into(),
            ));
        }

        let transport = MultiTransport::new(ifaces);
        self.finalize_start(
            &mut guard,
            identity,
            me,
            my_lxmf_dest,
            store,
            config,
            transport,
            ble_port,
        )
        .await?;
        Ok(format!("ble://{own_id_hex}"))
    }

    /// Step 6 S5 (D7): BLE battery profile from the config
    /// (`[ble] power_mode`, default `balanced`). Kotlin
    /// `BleRadioManager` maps it to Scan/AdvertiseSettings modes.
    /// Sync — a pure config read, without node state.
    pub fn ble_power_mode(&self) -> String {
        self.load_config().ble.power_mode.as_str().to_string()
    }

    /// Request a stop. If the node is not running — `NotRunning`. Waits for the
    /// task to finish via `JoinHandle`. Dropping `RunState` closes the
    /// broadcast channel — all `recv_event` calls get `None`.
    ///
    /// `node_loop` has no failure exit (`Infallible`); only its panic is an
    /// error here.
    pub async fn stop(&self) -> Result<(), FfiError> {
        let state = self.state.lock().await.take().ok_or(FfiError::NotRunning)?;
        state.cancel.cancel();
        match state.join.await {
            Ok(Ok(())) => Ok(()),
            Err(e) => Err(FfiError::Transport(format!("node_loop panicked: {e}"))),
        }
    }

    /// Long-poll of events from the channel. `Ok(None)` — the node is not running (channel not yet
    /// opened) or was stopped normally via `stop()`. `Err` — the
    /// `node_loop` finished ON ITS OWN, before `stop()` (a panic or an internal
    /// error) — `PANIC-IN-BACKGROUND-TASK-IS-SILENT`. The Kotlin Flow calls it
    /// in a loop; `Err` here is the only signal to the caller that the node died
    /// unrequested (without it `Ok(None)` is indistinguishable from "no events yet").
    ///
    /// **Single-consumer contract.** Internally it holds the receiver lock via a
    /// `Mutex` — two simultaneous `recv_event()` calls would deadlock (the second waits for the
    /// first). The caller must guarantee a single listener (one Kotlin Flow). For fan-out —
    /// multicast it already on the Kotlin side (`SharedFlow`).
    ///
    /// The lock on `events_rx`/`receipts_rx` is held the whole time of the call; on
    /// `state` only `try_lock` is taken inside [`Self::event_channel_closed`]
    /// — non-blocking, so a hanging `recv_event` does not deadlock `stop()`.
    pub async fn recv_event(&self) -> Result<Option<NodeEvent>, FfiError> {
        let mut eguard = self.events_rx.lock().await;
        let mut rguard = self.receipts_rx.lock().await;
        let (erx, rrx) = match (eguard.as_mut(), rguard.as_mut()) {
            (Some(e), Some(r)) => (e, r),
            _ => return Ok(None),
        };
        // PROD-FFI-DROP-PATHS #2: we drain two lanes. `biased` gives
        // priority to the reliable receipts lane (delivery statuses/spool do not
        // lag behind a burst of droppable events). Both lanes are closed
        // synchronously — `node_loop` holds the only clone of each sender
        // (`finalize_start`) and drops both clones together when it
        // finishes, for any reason. Loop: skip the `None`s from
        // `convert_core_event` (a core event without an FFI mirror, e.g.
        // `SessionDesyncDetected`). Cancel-safety: `recv` cancel-safe;
        // select! does not lose a message.
        loop {
            let core = tokio::select! {
                biased;
                r = rrx.recv() => r,
                e = erx.recv() => e,
            };
            match core {
                Some(core) => {
                    if let Some(ev) = convert_core_event(core) {
                        return Ok(Some(ev));
                    }
                }
                None => return self.event_channel_closed().await,
            }
        }
    }

    /// Both mpsc event channels have closed (0 senders). Distinguishes WHY:
    /// `stop()` synchronously takes `RunState` (`state.take()`) BEFORE
    /// `cancel()`/`join`, so by the time its own drop of `RunState` and the later exit of
    /// `node_loop` close the channel, `self.state` is already `None`. If, at the moment of closing,
    /// `self.state` still holds `RunState` — then `stop()` was not called, and `node_loop` closed
    /// the channel itself: a panic (unwind drops `ctx`) or an `Err` return from inside the
    /// loop. `PANIC-IN-BACKGROUND-TASK-IS-SILENT`: previously both cases
    /// gave an indistinguishable `None`.
    ///
    /// `try_lock`, not `lock().await`: if `stop()` is holding `state` right now, the closing
    /// is its job, there is nothing to wait for.
    async fn event_channel_closed(&self) -> Result<Option<NodeEvent>, FfiError> {
        let Ok(mut guard) = self.state.try_lock() else {
            return Ok(None);
        };
        let Some(state) = guard.take() else {
            return Ok(None);
        };
        drop(guard);
        match state.join.await {
            Ok(Ok(())) => Ok(None),
            Err(e) => Err(FfiError::Transport(format!("node_loop panicked: {e}"))),
        }
    }

    /// Enqueue an LXMF message for sending. Returns `send_id`
    /// (or `send_id_hint`, if given; otherwise a generated one).
    ///
    /// The method does **not block** — all delivery (path lookup, build, transport)
    /// is performed by `node_loop`. The caller follows progress via `recv_event` —
    /// `NodeEvent::SendReceipt { send_id, status }` arrives in the order
    /// `Queued → Sending → Delivered{Packet} → Delivered{Lxmf}` or `Failed`.
    ///
    /// An unknown `recipient_hash` does not fail at once: the node sends a path
    /// request and waits. A channel post ends `Failed { reason: "NoPath" }` when
    /// the pathfinder's retries run out; a 1-1 body waits for its secure
    /// session, and a path that does not resolve within the node's
    /// `RATCHET_ESTABLISH_PATH_TTL` arrives as `SecureSessionFailed`.
    #[allow(clippy::too_many_arguments)]
    pub async fn send_lxmf(
        &self,
        send_id_hint: Option<String>,
        recipient_hash_hex: String,
        title: String,
        content: String,
        ttl_secs: Option<u32>,
        reply_quote: Option<String>,
        // MSGR-ATTACH R4b: image (`name`=type png/jpg/webp); files
        // (`name`=name). Small → opportunistic; large → an honest
        // Failed (Resource-over-Link = R4b-integ carry).
        image: Option<Attachment>,
        files: Vec<Attachment>,
    ) -> Result<String, FfiError> {
        let recipient_hash = parse_dest_hash(&recipient_hash_hex)?;
        let send_id = send_id_hint.unwrap_or_else(generate_send_id);

        let cmd = CoreCommand::SendLxmf {
            send_id: send_id.clone(),
            recipient_hash,
            title: title.into_bytes(),
            content: content.into_bytes(),
            ttl_secs,
            reply_quote,
            image: image.map(|a| (a.name, a.bytes)),
            files: files.into_iter().map(|a| (a.name, a.bytes)).collect(),
            channel_id_hex: None,
            rel_from_hex: None,
        };
        self.dispatch_command(cmd).await?;
        Ok(send_id)
    }

    /// `SEND-WITHOUT-TRANSPORT-NOT-PERSISTED`: put the message into the
    /// "waiting for transport" queue — when [`Self::send_lxmf`] refused with `NotRunning`.
    ///
    /// While no transport is enabled, `node_loop` is not started at all
    /// (Android: `MinService.applyTransport`, the "else off" branch), and the command
    /// path returns `NotRunning` BEFORE any write to the DB. Previously what the user had written
    /// ended here: nothing appeared in `messages.db`, and restarting the app wiped the message
    /// clean, even though the interface promised "it will go later".
    ///
    /// Store-direct path, like [`Self::saved_add`] and [`Self::history`]: the node
    /// is not needed and cannot be needed — it does not exist. The row gets status
    /// `awaiting_transport`, no queue engine sees it, and at the nearest node start the
    /// startup drain pushes it through the usual send path under the SAME `send_id`
    /// (the bubble in the UI does not split in two).
    ///
    /// The LXMF frame cannot be assembled here, and this is not economy: the frame needs
    /// the recipient's public key and a live path, and the path lives in the node, which
    /// is absent. Therefore `payload` is empty, and everything needed for assembly (text, header,
    /// TTL, quote, attachment) lies in its own columns.
    ///
    /// Returns the `send_id` — the same one `send_lxmf` would return.
    #[allow(clippy::too_many_arguments)]
    pub fn queue_lxmf_offline(
        &self,
        identity: String,
        send_id_hint: Option<String>,
        recipient_hash_hex: String,
        title: String,
        content: String,
        ttl_secs: Option<u32>,
        reply_quote: Option<String>,
        image: Option<Attachment>,
        files: Vec<Attachment>,
    ) -> Result<String, FfiError> {
        let recipient_hash = parse_dest_hash(&recipient_hash_hex)?;
        if content.is_empty() && image.is_none() && files.is_empty() {
            return Err(FfiError::InvalidArgument("empty message".into()));
        }
        let send_id = send_id_hint.unwrap_or_else(generate_send_id);
        let store = self.open_store(&identity)?;
        let now_ms = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_millis() as i64)
            .unwrap_or(0);
        let title_bytes = title.into_bytes();
        let content_bytes = content.into_bytes();
        let quote_bytes = reply_quote.map(|q| q.into_bytes());
        // As on the node's send path: the FIRST file is persisted (UX — one attachment
        // at a time), the picture in a separate pair of columns.
        let first_file = files.first();
        store
            .outbox_insert_awaiting_transport(min_store::outbox::OutboxInsertFull {
                send_id: &send_id,
                dest_hash: recipient_hash,
                payload: &[],
                payload_kind: min_store::outbox::PayloadKind::Empty,
                title: if title_bytes.is_empty() {
                    None
                } else {
                    Some(&title_bytes[..])
                },
                content: &content_bytes,
                now_ms,
                // The same calculation as `min_node::ttl_deadline`: the TTL is counted
                // from the moment of writing, not from the moment of sending — otherwise a
                // message that lay in the queue for a week would get a fresh lifetime at
                // the recipient.
                expires_at_ms: ttl_secs.map(|s| now_ms + (s as i64) * 1000),
                reply_quote: quote_bytes.as_deref(),
                // The wire timestamp will appear once the frame is really assembled.
                lxmf_timestamp_f64: None,
                image_bytes: image.as_ref().map(|a| a.bytes.as_slice()),
                image_type: image.as_ref().map(|a| a.name.as_str()),
                file_name: first_file.map(|f| f.name.as_bytes()),
                file_bytes: first_file.map(|f| f.bytes.as_slice()),
            })
            .map_err(|e| FfiError::Store(e.to_string()))?;
        Ok(send_id)
    }

    /// `GROUP-CHANNEL-SEND-WITHOUT-TRANSPORT-LOST`: put the message of an
    /// MLS group into the "waiting for transport" queue — when
    /// [`Self::send_group_message`] refused with `NotRunning`.
    ///
    /// The same scene as [`Self::queue_lxmf_offline`], and the same store-direct
    /// path: no node, the command path refuses BEFORE any write to the DB.
    /// It differs only in the home of the waiting row. For 1-1 it is `outbox`, for a group —
    /// `group_inbox`, that is, the history of that same group: a group post has no
    /// single recipient, and `outbox.dest_hash` is declared `NOT NULL`, and substituting
    /// someone's address there would mean showing the post in the 1-1 feed with that
    /// person. Decision 2026-09-03.
    ///
    /// The message is immediately visible in the group history with a `pending` mark — the bubble
    /// stands where it was written and does not lie about delivery.
    ///
    /// Returns the `send_id` — the same one `send_group_message` would return, and
    /// it is under this one that the startup drain hands the message to the node.
    pub fn queue_group_message_offline(
        &self,
        identity: String,
        send_id_hint: Option<String>,
        group_id_hex: String,
        plaintext: String,
    ) -> Result<String, FfiError> {
        let group_id = hex::decode(group_id_hex.trim())
            .map_err(|e| FfiError::InvalidArgument(format!("group_id_hex not valid hex: {e}")))?;
        if plaintext.is_empty() {
            return Err(FfiError::InvalidArgument("empty message".into()));
        }
        let send_id = send_id_hint.unwrap_or_else(generate_send_id);
        // The same sender that the node sets after the real send
        // (`my_lxmf_dest_hash(me)`) — otherwise the row before and after parsing
        // would look like it came from different people.
        let sender = self.saved_dest_hash(&identity)?;
        let store = self.open_store(&identity)?;
        store
            .group_inbox_insert_pending(
                &group_id,
                sender,
                plaintext.as_bytes(),
                current_time_ms(),
                &send_id,
            )
            .map_err(|e| FfiError::Store(e.to_string()))?;
        Ok(send_id)
    }

    /// `GROUP-CHANNEL-SEND-WITHOUT-TRANSPORT-LOST`: put a post into a channel or
    /// roster group into the "waiting for transport" queue — when [`Self::roster_post`]
    /// refused with `NotRunning`.
    ///
    /// The home of the waiting row is `roster_posts`, the feed of this very channel: the reason
    /// is the same as for [`Self::queue_group_message_offline`], and here it is even stricter —
    /// the owner's post has as many recipients as there are members.
    ///
    /// Returns the identifier of the WAITING ROW, not of a future send. The post will be
    /// sent as one copy per member, each with its own `send_id`, and they cannot be known
    /// in advance: the membership at the moment of the network's return may already be
    /// different.
    pub fn queue_roster_post_offline(
        &self,
        identity: String,
        roster_id_hex: String,
        content: String,
    ) -> Result<String, FfiError> {
        let rid = parse_roster_id_hex(&roster_id_hex)?;
        if content.is_empty() {
            return Err(FfiError::InvalidArgument("empty message".into()));
        }
        let source_hash = self.saved_dest_hash(&identity)?;
        let store = self.open_store(&identity)?;
        store
            .roster_get(&rid)
            .map_err(|e| FfiError::Store(e.to_string()))?
            .ok_or_else(|| FfiError::NotFound(format!("roster {roster_id_hex}")))?;
        let now_ms = current_time_ms();
        let send_id = generate_send_id();
        store
            .roster_post_insert_pending(
                &rid,
                &source_hash,
                content.as_bytes(),
                // The same time source as `received_at_ms`: the feed
                // is sorted by wire-ts, and drifted clocks would place
                // our own post not where the user put it.
                now_ms as f64 / 1000.0,
                now_ms,
                &send_id,
            )
            .map_err(|e| FfiError::Store(e.to_string()))?;
        Ok(send_id)
    }

    /// MSGR-EDITDEL B4: request an edit of our outbox row + send a
    /// meta-msg to the peer. `target_ts_f64` identifies the row (the same
    /// as `HistoryItem.lxmf_timestamp_f64`). The recipient applies it to
    /// its inbox via the B3 dispatcher. Returns the send_id (for
    /// correlation with SendReceipt).
    pub async fn send_edit(
        &self,
        peer_hash_hex: String,
        target_ts_f64: f64,
        new_content: String,
    ) -> Result<String, FfiError> {
        let recipient_hash = parse_dest_hash(&peer_hash_hex)?;
        let send_id = generate_send_id();
        self.dispatch_command(CoreCommand::SendEdit {
            send_id: send_id.clone(),
            recipient_hash,
            target_ts_f64,
            new_content,
        })
        .await?;
        Ok(send_id)
    }

    /// MSGR-EDITDEL B4: delete our outbox row + send a meta-msg to the peer.
    pub async fn send_delete(
        &self,
        peer_hash_hex: String,
        target_ts_f64: f64,
    ) -> Result<String, FfiError> {
        let recipient_hash = parse_dest_hash(&peer_hash_hex)?;
        let send_id = generate_send_id();
        self.dispatch_command(CoreCommand::SendDelete {
            send_id: send_id.clone(),
            recipient_hash,
            target_ts_f64,
        })
        .await?;
        Ok(send_id)
    }

    /// A-S4d: initiate a PQXDH→MLS secure session with the peer (HIT-only).
    /// Kotlin calls it on a tap on the Shield indicator of the chat header.
    /// Idempotent: already Established / Pending = no-op in core. Completion
    /// arrives via `NodeEvent::SecureSessionEstablished/Failed`.
    pub async fn establish_secure_session(&self, dest_hash_hex: String) -> Result<(), FfiError> {
        let dest_hash = parse_dest_hash(&dest_hash_hex)?;
        self.dispatch_command(CoreCommand::EstablishSecureSession { dest_hash })
            .await
    }

    /// FT-1: bootstrap of identity exchange when adding a contact via QR.
    /// The QR carries only dest_hash (without the pub key), so core does an
    /// immediate self-announce (the peer learns our pub key → can
    /// verify our incoming messages) + PathRequest for `dest_hash` (we
    /// learn the path/identity of the peer — it answers with a self-announce). Without
    /// this, the first message to a QR contact parks in MISS until the next
    /// periodic announce tick. Kotlin calls it in `onConfirm` of
    /// NewChatDialog after the QR scan. Idempotent; light-weight (NOT a Link).
    pub async fn resolve_contact(&self, dest_hash_hex: String) -> Result<(), FfiError> {
        let dest_hash = parse_dest_hash(&dest_hash_hex)?;
        self.dispatch_command(CoreCommand::ResolveContact { dest_hash })
            .await
    }

    /// Contact-delete S3: hard-wipe of all per-peer 1:1 states by
    /// `peer_hash_hex` (16B dest_hash in hex). Clears inbox/outbox/
    /// known_destinations (Store) + in-memory `path_table` + running
    /// `ratchet_registry`. **Does NOT touch** `mls_state` (a separate
    /// `reset_ratchet`) nor `nonce_journal` (global replay protection).
    /// Idempotent. The Android `ContactStore` (alias/QR/verified) is cleared by the
    /// caller (Kotlin) — here only the Rust state.
    pub async fn forget_contact(&self, peer_hash_hex: String) -> Result<(), FfiError> {
        let peer_hash = parse_dest_hash(&peer_hash_hex)?;
        self.dispatch_command(CoreCommand::ForgetContact { peer_hash })
            .await
    }

    /// A-S1 S4a: reset the persisted MLS state for a peer — deletes the row
    /// `mls_state` by `peer_credential_pk_hex` (= the same hex that came in
    /// `NodeEvent::SessionDesyncDetected`). Idempotent: silently ok if the
    /// row is already gone. **Does NOT initiate** a new handshake automatically;
    /// the UI must separately call `establish_secure_session(dest_hash)`
    /// if a fresh BUNDLE_REQUEST is needed.
    pub async fn reset_ratchet(&self, peer_credential_pk_hex: String) -> Result<(), FfiError> {
        let peer_credential_pk = hex::decode(&peer_credential_pk_hex)
            .map_err(|_| FfiError::InvalidArgument("peer_credential_pk_hex: not hex".into()))?;
        self.dispatch_command(CoreCommand::ResetRatchet { peer_credential_pk })
            .await
    }

    /// TASK-177: the rollback-anchor generation `identity`'s `messages.db`
    /// was last seen at; 0 if never anchored. The platform holds the other
    /// half of the anchor and compares the two before the node starts.
    pub fn rollback_anchor(&self, identity: String) -> Result<u64, FfiError> {
        self.open_store(&identity)?
            .rollback_anchor()
            .map_err(|e| FfiError::Store(e.to_string()))
    }

    /// TASK-177: record the anchor generation the platform has just moved to.
    pub fn set_rollback_anchor(&self, identity: String, generation: u64) -> Result<(), FfiError> {
        self.open_store(&identity)?
            .set_rollback_anchor(generation)
            .map_err(|e| FfiError::Store(e.to_string()))
    }

    /// TASK-177: drop the 1:1 MLS states of a `messages.db` the platform
    /// found rolled back; their peers rotate onto new handshakes. Refused
    /// while the node runs: its live sessions would save over the gap.
    pub async fn forget_rolled_back_states(
        &self,
        identity: String,
    ) -> Result<RolledBackStates, FfiError> {
        let guard = self.state.lock().await;
        if guard.is_some() {
            return Err(FfiError::AlreadyRunning);
        }
        let store_path = self.store_path(&identity)?;
        let dek = self.dek_unlocked()?;
        let found = tokio::task::spawn_blocking(move || {
            min_store::Store::open(&store_path, dek)
                .and_then(|mut store| store.forget_rolled_back_states())
                .map_err(|e| FfiError::Store(e.to_string()))
        })
        .await
        .map_err(|e| FfiError::Io(format!("forget_rolled_back_states: {e}")))??;
        drop(guard);
        Ok(RolledBackStates {
            pair_sessions: found.pair_sessions as u32,
            groups: found.groups as u32,
        })
    }

    /// MSGR-READ: high-level helper for the UI "the user opened a chat with
    /// the peer". Fetches the cursor (MAX lxmf_timestamp_f64 from the inbox for
    /// the peer) and sends the read receipt. Empty inbox ⇒ no-op (nothing to "read").
    /// Hides the cursor mechanics from Kotlin (the UI just says "opened the chat").
    pub async fn mark_chat_read(
        &self,
        identity: String,
        peer_hash_hex: String,
    ) -> Result<(), FfiError> {
        let peer_hash = parse_dest_hash(&peer_hash_hex)?;
        let store_path = self.store_path(&identity)?;
        let store = min_store::Store::open(&store_path, self.dek_unlocked()?)
            .map_err(|e| FfiError::Store(e.to_string()))?;
        let cursor = store
            .inbox_max_lxmf_timestamp(peer_hash)
            .map_err(|e| FfiError::Store(e.to_string()))?;
        let Some(read_to_f64) = cursor else {
            return Ok(()); // an empty inbox from the peer — nothing to acknowledge
        };
        self.dispatch_command(CoreCommand::SendReadReceipt {
            peer_hash,
            read_to_f64,
        })
        .await
    }

    /// MSGR-REACT: send an emoji reaction to a message from the peer or to
    /// one's own message (self-react). `target_ts_f64` = `HistoryItem.
    /// lxmf_timestamp_f64` of the target row (the UI takes it straight from ChatMsg).
    /// `emoji=""` ⇒ unreact (clear slot). node_loop does local echo
    /// synchronously (the UI is updated via the `ReactionApplied` event at once,
    /// without waiting for delivery), then a HIT-only wire send (no path ⇒ silent
    /// drop). The command is async, returns no status (volatile meta).
    pub async fn send_reaction(
        &self,
        peer_hash_hex: String,
        target_ts_f64: f64,
        emoji: String,
    ) -> Result<(), FfiError> {
        let peer_hash = parse_dest_hash(&peer_hash_hex)?;
        self.dispatch_command(CoreCommand::SendReaction {
            peer_hash,
            target_ts_f64,
            emoji,
        })
        .await
    }

    /// MSGR-TYPING (meta-LXMF): ping the peer with a typing marker. Send-side
    /// debounce ≥5s between sends is controlled by the UI (Android side);
    /// here it is fire-and-forget HIT-only. The receiver sees it → 8s indicator.
    pub async fn send_typing(&self, peer_hash_hex: String) -> Result<(), FfiError> {
        let peer_hash = parse_dest_hash(&peer_hash_hex)?;
        self.dispatch_command(CoreCommand::SendTyping { peer_hash })
            .await
    }

    /// SCRSEC-2 A (screen-policy): tell the peer the current state of toggle A
    /// (`no_screenshot`). Sent on opening the chat + when the toggle flips.
    /// HIT-only opportunistic; path-miss → silent drop.
    pub async fn send_screen_policy(
        &self,
        peer_hash_hex: String,
        no_screenshot: bool,
        no_forward: bool,
    ) -> Result<(), FfiError> {
        let peer_hash = parse_dest_hash(&peer_hash_hex)?;
        self.dispatch_command(CoreCommand::SendScreenPolicy {
            peer_hash,
            no_screenshot,
            no_forward,
        })
        .await
    }

    /// MSGR-PROFILE (unit 16): send the peer our micro-avatar. The ceiling
    /// (`avatar_max_bytes`) is the geometry of ONE packet, not a matter of taste: the Resource path
    /// is not built in v1, so the photo must arrive in one opportunistic-
    /// packet. If the ceiling is exceeded, the node will not send at all (loud warn).
    pub async fn send_avatar(
        &self,
        peer_hash_hex: String,
        avatar: Vec<u8>,
    ) -> Result<(), FfiError> {
        let peer_hash = parse_dest_hash(&peer_hash_hex)?;
        self.dispatch_command(CoreCommand::SendAvatar { peer_hash, avatar })
            .await
    }

    /// MSGR-PROFILE: the avatar ceiling on the wire in bytes — so that Kotlin squeezes
    /// the picture to THE SAME boundary, not to its own copy of the number.
    pub fn avatar_max_bytes(&self) -> u32 {
        min_node::MAX_AVATAR_BYTES as u32
    }

    /// SCRSEC-2 notification: tell the peer "I took a screenshot of our chat".
    /// HIT-only opportunistic (mirror send_typing).
    pub async fn send_screenshot_taken(&self, peer_hash_hex: String) -> Result<(), FfiError> {
        let peer_hash = parse_dest_hash(&peer_hash_hex)?;
        self.dispatch_command(CoreCommand::SendScreenshotTaken { peer_hash })
            .await
    }

    /// GROUP-leave-wire S2: send the owner of roster R a signal "I am leaving".
    /// Caller (Android) has already run `roster_delete(R)` locally; here only
    /// the wire notification. HIT-only opportunistic; path miss → silent.
    ///
    /// `owner_hash_hex` — the owner's **LXMF delivery-dest**
    /// ([`RosterInfo::owner_dest_hash_hex`]), not the identity hash: it is used for
    /// the lookup in `path_table`, and the receiving side verifies against
    /// `lxmf.source_hash`.
    pub async fn send_roster_leave(
        &self,
        owner_hash_hex: String,
        roster_id_hex: String,
    ) -> Result<(), FfiError> {
        let owner_hash = parse_dest_hash(&owner_hash_hex)?;
        self.dispatch_command(CoreCommand::SendRosterLeave {
            owner_hash,
            roster_id_hex,
        })
        .await
    }

    /// GROUP-remove-wire S2: the owner sends the excluded member a signal
    /// "you are removed from roster R". Caller (Android) has already run locally
    /// `roster_remove_member`. HIT-only; path-miss → silent.
    ///
    /// `member_hash_hex` — the excluded member's **LXMF delivery-dest**
    /// ([`RosterMemberInfo::member_dest_hash_hex`]), not the identity hash.
    /// `member_identity_hex` is accepted in both the hybrid and the core form and
    /// is reduced to core-64 (`wire_member_identity_hex`) — onto the wire goes
    /// only it.
    pub async fn send_roster_remove(
        &self,
        member_hash_hex: String,
        roster_id_hex: String,
        member_identity_hex: String,
    ) -> Result<(), FfiError> {
        let member_hash = parse_dest_hash(&member_hash_hex)?;
        let member_identity_hex = wire_member_identity_hex(&member_identity_hex)?;
        self.dispatch_command(CoreCommand::SendRosterRemove {
            member_hash,
            roster_id_hex,
            member_identity_hex,
        })
        .await
    }

    /// `ROSTER-ADD-MEMBER-NO-PRODUCTION-PATH`: owner invites the known
    /// contact `target_dest_hash_hex` into roster `roster_id_hex` directly,
    /// bypassing the out-of-band QR/share. Does not mutate the local store:
    /// membership appears after the target accepts and its join round-trips
    /// (`SendRosterJoin` → `apply_incoming_roster_join`).
    ///
    /// Returns the `send_id` under which the node reports the outcome as
    /// `NodeEvent::SendReceipt`: `Sending` once the invite is on the secure
    /// Link, `Failed { reason }` when the caller is not the owner, no secure
    /// session to the target is up yet (establishment is started then, so a
    /// retry can succeed) or the session's Link is down. `send_id_hint` works
    /// as in `send_lxmf`: a caller-made id lets the UI match a receipt that
    /// arrives before this call returns.
    pub async fn roster_invite_member(
        &self,
        send_id_hint: Option<String>,
        target_dest_hash_hex: String,
        roster_id_hex: String,
    ) -> Result<String, FfiError> {
        let target_dest_hash = parse_dest_hash(&target_dest_hash_hex)?;
        let send_id = send_id_hint.unwrap_or_else(generate_send_id);
        self.dispatch_command(CoreCommand::SendRosterInvite {
            send_id: send_id.clone(),
            target_dest_hash,
            roster_id_hex,
        })
        .await?;
        Ok(send_id)
    }

    /// GROUP-FS F11-S1: create an MLS group with oneself as the owner. `name`
    /// — a UI label (stored only on the Kotlin GroupStore side, not in the
    /// wire/MLS). `initial_members_hex` — LXMF dest hashes (`ADDRESS_LEN`
    /// = 24 bytes ⇒ 48 hex characters)
    /// of future members; node_loop generates a pending invite with TTL=1h and sends
    /// `min:kp_req` opportunistic HIT-only. The group exists right after
    /// `CreateGroup` (epoch=1, `members=[me]`); adding members proceeds
    /// asynchronously via kp_resp + Welcome. Returns `()` — the `group_id`
    /// arrives in the next `NodeEvent::GroupCreated`. See
    /// `NodeCommand::CreateGroup` for the full semantics.
    pub async fn create_group(
        &self,
        name: String,
        initial_members_hex: Vec<String>,
    ) -> Result<(), FfiError> {
        let mut initial_members = Vec::with_capacity(initial_members_hex.len());
        for h in &initial_members_hex {
            initial_members.push(parse_dest_hash(h)?);
        }
        self.dispatch_command(CoreCommand::CreateGroup {
            name,
            initial_members,
        })
        .await
    }

    /// GROUP-FS F11-S1: add a new member to an existing MLS group.
    /// `group_id_hex` — `Session::group_id_bytes` (hex; arrived in
    /// `GroupCreated`/`GroupMemberAdded`). `member_dest_hash_hex` — LXMF
    /// dest-hash of the invitee. The caller (UI) has already checked the role policy
    /// (owner/admin). node_loop registers a pending invite with TTL=1h and sends
    /// `min:kp_req`. UI progress via `GroupMemberAdded` /
    /// `GroupMemberInviteFailed`. See `NodeCommand::AddGroupMember`.
    pub async fn add_group_member(
        &self,
        group_id_hex: String,
        member_dest_hash_hex: String,
    ) -> Result<(), FfiError> {
        let group_id = hex::decode(group_id_hex.trim())
            .map_err(|e| FfiError::InvalidArgument(format!("group_id_hex not valid hex: {e}")))?;
        let member_dest_hash = parse_dest_hash(&member_dest_hash_hex)?;
        self.dispatch_command(CoreCommand::AddGroupMember {
            group_id,
            member_dest_hash,
        })
        .await
    }

    /// GROUP-FS F11-S1: send an application message to an MLS group.
    /// MLS encrypt → fan-out with one LXMF per each known member
    /// (HIT-only opportunistic). A path miss to a specific member = silent
    /// drop (the epoch is not harmed; the member will trigger the pathfinder itself on seeing
    /// the next Commit). Returns the `send_id` for correlation with the future
    /// `SendReceipt`. See `NodeCommand::SendGroupMessage`.
    pub async fn send_group_message(
        &self,
        send_id_hint: Option<String>,
        group_id_hex: String,
        plaintext: String,
    ) -> Result<String, FfiError> {
        let group_id = hex::decode(group_id_hex.trim())
            .map_err(|e| FfiError::InvalidArgument(format!("group_id_hex not valid hex: {e}")))?;
        let send_id = send_id_hint.unwrap_or_else(generate_send_id);
        self.dispatch_command(CoreCommand::SendGroupMessage {
            send_id: send_id.clone(),
            group_id,
            plaintext: plaintext.into_bytes(),
        })
        .await?;
        Ok(send_id)
    }

    /// GROUP-FS F8 S3: remove a member from an existing MLS group.
    /// `group_id_hex` — `Session::group_id_bytes` (hex);
    /// `member_dest_hash_hex` — the LXMF dest-hash of the one to remove. node_loop does
    /// `Session::remove_member_by_identity` + Commit fan-out HIT-only to
    /// the remaining ones.
    ///
    /// One can remove only someone whose MLS credential is known to us: one invited
    /// by us personally (`kp_resp`) or the group owner (the pair is recorded at
    /// joining, from the owner binding of the Welcome, but removing the owner itself is
    /// forbidden). Other participants — cannot, and this is NOT a call error:
    /// `Ok(())` here means only "command accepted".
    ///
    /// The outcome arrives as an event: success — [`NodeEvent::GroupMemberRemoved`],
    /// refusal — [`NodeEvent::GroupMemberRemoveFailed`]. One must wait for both;
    /// there must be no silence in response to this command.
    /// See `NodeCommand::RemoveGroupMember`.
    pub async fn remove_group_member(
        &self,
        group_id_hex: String,
        member_dest_hash_hex: String,
    ) -> Result<(), FfiError> {
        let group_id = hex::decode(group_id_hex.trim())
            .map_err(|e| FfiError::InvalidArgument(format!("group_id_hex not valid hex: {e}")))?;
        let member_dest_hash = parse_dest_hash(&member_dest_hash_hex)?;
        self.dispatch_command(CoreCommand::RemoveGroupMember {
            group_id,
            member_dest_hash,
        })
        .await
    }

    /// GROUP-ROLES S4: admin action changing a member's role (promote/demote).
    /// `group_id_hex` — `Session::group_id_bytes` (hex); `target_dest_hash_hex`
    /// — LXMF dest-hash of the member; `new_role` = `Role::to_u8`
    /// (0=Owner/1=Admin/2=Member). node_loop builds a commit of the new
    /// role registry (`GroupRegistry::change_role`); on success it emits
    /// `GroupRoleChanged` and fans out the commit to the remaining members. On reject
    /// (not authorized / `V` refused / reserved byte / unknown group) — log
    /// without an event. See `NodeCommand::ChangeGroupRole`.
    pub async fn change_group_role(
        &self,
        group_id_hex: String,
        target_dest_hash_hex: String,
        new_role: u8,
    ) -> Result<(), FfiError> {
        let group_id = hex::decode(group_id_hex.trim())
            .map_err(|e| FfiError::InvalidArgument(format!("group_id_hex not valid hex: {e}")))?;
        let target_dest_hash = parse_dest_hash(&target_dest_hash_hex)?;
        self.dispatch_command(CoreCommand::ChangeGroupRole {
            group_id,
            target_dest_hash,
            new_role,
        })
        .await
    }

    /// GROUP-ROLES S7: request a snapshot of the group members' roles for UI hydration.
    /// `member_dest_hashes_hex` — UI-known dest_hashes (lowercase hex). node_loop
    /// reads the authoritative `role_of` of each + the openness and emits
    /// [`NodeEvent::GroupRolesSnapshot`]. Async fire-and-forget — the reply
    /// arrives as an event, not via return (command→event, NodeCommand=Clone).
    /// A group unknown to Rust ⇒ an empty snapshot. See
    /// `NodeCommand::RequestGroupRoles`.
    pub async fn request_group_roles(
        &self,
        group_id_hex: String,
        member_dest_hashes_hex: Vec<String>,
    ) -> Result<(), FfiError> {
        let group_id = hex::decode(group_id_hex.trim())
            .map_err(|e| FfiError::InvalidArgument(format!("group_id_hex not valid hex: {e}")))?;
        let mut dests = Vec::with_capacity(member_dest_hashes_hex.len());
        for h in &member_dest_hashes_hex {
            dests.push(parse_dest_hash(h)?);
        }
        self.dispatch_command(CoreCommand::RequestGroupRoles { group_id, dests })
            .await
    }

    /// `GROUP-BLOCKLIST-NO-SNAPSHOT-FFI`: ask the node for the members blocked
    /// in a group right now, to hydrate the UI blocklist after a restart.
    ///
    /// Fire-and-forget: the answer is one [`NodeEvent::GroupMemberBlocked`]
    /// with `inserted = false` per blocked member, on the same reliable band as
    /// the live acks. The node emits it in command order, so a
    /// `GroupMemberUnblocked` of a later command always arrives after the
    /// snapshot and wins in a Set-reducer. Unknown group ⇒ no events. See
    /// `NodeCommand::RequestGroupBlocklist`.
    pub async fn request_group_blocklist(&self, group_id_hex: String) -> Result<(), FfiError> {
        let group_id = hex::decode(group_id_hex.trim())
            .map_err(|e| FfiError::InvalidArgument(format!("group_id_hex not valid hex: {e}")))?;
        self.dispatch_command(CoreCommand::RequestGroupBlocklist { group_id })
            .await
    }

    /// `PKT-F10d` **G1**: "fetch my mail" from a propagation node.
    ///
    /// Before this, what was stored on the node left **only by push**: the node waited
    /// for the announce
    /// of the recipient and itself reached out to it over a Link. So delivery required
    /// the node to reach out in the reverse direction — and the recipient had no way to
    /// retry, nor to learn whether anything was waiting for it.
    ///
    /// There are no arguments: where to go is known from `propagation.node_dest_hex` in the config
    /// of the node; whose mail to fetch — the own delivery address. Fire-and-forget:
    /// the sync progress arrives as [`NodeEvent::PropagationSyncState`], the messages themselves as
    /// ordinary [`NodeEvent::LxmfReceived`].
    ///
    /// The node's reply travels in one packet, so one page holds no more than
    /// `min_node::propagation_sync::MAX_SYNC_IDS` envelopes — but the call
    /// takes the queue IN FULL: on receiving a full page, the client itself requests
    /// the next one (`PKT-F10d-G1-SYNC-CAP`), until the queue runs out or does not
    /// hit `MAX_SYNC_ROUNDS` pages per session. A repeated call is needed
    /// only after a refusal (`state = "failed"`, the reason in `reason`).
    pub async fn sync_propagation(&self) -> Result<(), FfiError> {
        self.dispatch_command(CoreCommand::SyncPropagation).await
    }

    /// GROUP-FS F8 S3: voluntarily leave an MLS group. Local drop +
    /// best-effort `min:mls_left` hint to the remaining ones via path_table.
    /// Honest boundary: we do not send a native SelfRemove (the blocker is NOT in
    /// openmls — `leave_group`/`leave_group_via_self_remove` there are public, and
    /// `min-ratchet` has no Proposal handling, see
    /// `GROUP-SELF-REMOVE-NO-PROPOSAL`), therefore the epoch of the others is NOT
    /// advanced automatically; the owner must manually do
    /// `remove_group_member` to remove the departed leaf. The UI on the self side gets
    /// `GroupLeft`, on the peer side — `GroupMemberLeft`. See
    /// `NodeCommand::LeaveGroup`.
    pub async fn leave_group(&self, group_id_hex: String) -> Result<(), FfiError> {
        let group_id = hex::decode(group_id_hex.trim())
            .map_err(|e| FfiError::InvalidArgument(format!("group_id_hex not valid hex: {e}")))?;
        self.dispatch_command(CoreCommand::LeaveGroup { group_id })
            .await
    }

    /// GROUP-FS F10 S1: add `member_dest_hash_hex` to the group's admin block list.
    /// Not per-node-local: GROUP-ROLES S6c distributes the action signed as a
    /// `min:member_block` and merges the copies by an LWW register. Idempotent.
    /// Effect: subsequent `min:kp_req` from this dest_hash are silently dropped;
    /// `add_group_member` with this dest_hash → `GroupMemberBlockedReject`.
    /// UI ack via `NodeEvent::GroupMemberBlocked`.
    pub async fn block_group_member(
        &self,
        group_id_hex: String,
        member_dest_hash_hex: String,
    ) -> Result<(), FfiError> {
        let group_id = hex::decode(group_id_hex.trim())
            .map_err(|e| FfiError::InvalidArgument(format!("group_id_hex not valid hex: {e}")))?;
        let member_dest_hash = parse_dest_hash(&member_dest_hash_hex)?;
        self.dispatch_command(CoreCommand::BlockGroupMember {
            group_id,
            member_dest_hash,
        })
        .await
    }

    /// GROUP-FS F10 S1: remove `member_dest_hash_hex` from the admin block list.
    /// Mirror of [`Self::block_group_member`], idempotent.
    pub async fn unblock_group_member(
        &self,
        group_id_hex: String,
        member_dest_hash_hex: String,
    ) -> Result<(), FfiError> {
        let group_id = hex::decode(group_id_hex.trim())
            .map_err(|e| FfiError::InvalidArgument(format!("group_id_hex not valid hex: {e}")))?;
        let member_dest_hash = parse_dest_hash(&member_dest_hash_hex)?;
        self.dispatch_command(CoreCommand::UnblockGroupMember {
            group_id,
            member_dest_hash,
        })
        .await
    }

    /// GROUP-FS F10 S4: request a new 32-byte QR invite token. Owner side.
    /// Ack: `NodeEvent::InviteTokenGenerated{group_id_hex, token_hex}`. UI
    /// assembles the QR-URL `min://invite?gid=...&inviter=<self_hex>&token=<token_hex>`.
    pub async fn generate_invite_token(&self, group_id_hex: String) -> Result<(), FfiError> {
        let group_id = hex::decode(group_id_hex.trim())
            .map_err(|e| FfiError::InvalidArgument(format!("group_id_hex not valid hex: {e}")))?;
        self.dispatch_command(CoreCommand::GenerateInviteToken { group_id })
            .await
    }

    /// GROUP-FS F10 S4: scanner-side accept. The scanner passes the token from the QR code
    /// to the inviter. The inviter validates the token + triggers AddGroupMember(self).
    /// The UI waits for `GroupCreated` (welcomed path) or silence (token unknown/expired).
    ///
    /// `GROUP-FABRICATED-IN-OWNERS-NAME`: `inviter_key_hex` (64 hex) and
    /// `group_id_hex` — the `key` and `gid` fields of the same QR. **Both are required and
    /// both are rejected when empty.** This is exactly the place where "gid not named"
    /// becomes a refusal rather than a quietly skipped check: skip it here —
    /// and the pin would stop holding "where to", while still looking set.
    pub async fn accept_invite_by_qr(
        &self,
        inviter_dest_hash_hex: String,
        inviter_key_hex: String,
        group_id_hex: String,
        token_hex: String,
    ) -> Result<(), FfiError> {
        let inviter_dest_hash = parse_dest_hash(&inviter_dest_hash_hex)?;
        let key_bytes = hex::decode(inviter_key_hex.trim()).map_err(|e| {
            FfiError::InvalidArgument(format!("inviter_key_hex not valid hex: {e}"))
        })?;
        if key_bytes.len() != min_identity::ED25519_PUB_LEN {
            return Err(FfiError::InvalidArgument(format!(
                "inviter_key must be {} bytes (got {})",
                min_identity::ED25519_PUB_LEN,
                key_bytes.len()
            )));
        }
        let mut inviter_key = [0u8; min_identity::ED25519_PUB_LEN];
        inviter_key.copy_from_slice(&key_bytes);
        let group_id = hex::decode(group_id_hex.trim())
            .map_err(|e| FfiError::InvalidArgument(format!("group_id_hex not valid hex: {e}")))?;
        if group_id.is_empty() {
            return Err(FfiError::InvalidArgument(
                "group_id_hex is empty: a QR without `gid` names no group to pin".into(),
            ));
        }
        let token_bytes = hex::decode(token_hex.trim())
            .map_err(|e| FfiError::InvalidArgument(format!("token_hex not valid hex: {e}")))?;
        if token_bytes.len() != 32 {
            return Err(FfiError::InvalidArgument(format!(
                "token must be 32 bytes (got {})",
                token_bytes.len()
            )));
        }
        let mut token = [0u8; 32];
        token.copy_from_slice(&token_bytes);
        self.dispatch_command(CoreCommand::AcceptInviteByQr {
            inviter_dest_hash,
            inviter_key,
            group_id,
            token,
        })
        .await
    }

    /// `GROUP-UNPINNED-WELCOME-JOINS-SILENTLY`: the person's answer to the question line
    /// (`NodeEvent::GroupInviteOffered`). `accept = true` joins by the
    /// very Welcome bytes that the node held back; `false` forgets
    /// them and returns to the pool the KeyPackage that this invitation held.
    /// Nothing is sent to the sender in either case. If the row for
    /// `sender_hex` is already gone (expired or answered) ⇒ a silent no-op.
    pub async fn answer_group_invite(
        &self,
        sender_hex: String,
        accept: bool,
    ) -> Result<(), FfiError> {
        let sender = parse_dest_hash(&sender_hex)?;
        self.dispatch_command(CoreCommand::AnswerGroupInvite { sender, accept })
            .await
    }

    /// A-S4d: send an LXMF over an Established secure session.
    /// Strict-explicit: no session ⇒ the caller gets SendStatus::Failed
    /// via `NodeEvent::SendReceipt` (NOT a silent fallback).
    /// PQ-BODY-1 P1a: full 1-1 body parity with `send_lxmf`
    /// (ttl/reply/image/files). `PKT-F12-mtu-policy`: a large attachment travels
    /// as a Resource over the secure Link (with the same MLS ciphertext), NOT
    /// an opportunistic fallback; `Failed` stayed above the Resource ceiling.
    #[allow(clippy::too_many_arguments)]
    pub async fn send_lxmf_secure(
        &self,
        send_id_hint: Option<String>,
        recipient_hash_hex: String,
        title: String,
        content: String,
        ttl_secs: Option<u32>,
        reply_quote: Option<String>,
        image: Option<Attachment>,
        files: Vec<Attachment>,
    ) -> Result<String, FfiError> {
        let recipient_hash = parse_dest_hash(&recipient_hash_hex)?;
        let send_id = send_id_hint.unwrap_or_else(generate_send_id);
        self.dispatch_command(CoreCommand::SendLxmfSecure {
            send_id: send_id.clone(),
            recipient_hash,
            title: title.into_bytes(),
            content: content.into_bytes(),
            ttl_secs,
            reply_quote,
            image: image.map(|a| (a.name, a.bytes)),
            files: files.into_iter().map(|a| (a.name, a.bytes)).collect(),
        })
        .await?;
        Ok(send_id)
    }

    /// SEC-9: APPLOCK lock — zero the DEK heap copy AND lock the
    /// live `min_store::Store` in `node_loop`. Idempotent.
    /// Caller (Kotlin `AppContainer.lock`) must ALWAYS call this method,
    /// even if the process is not active: zeroing self.dek = honest accounting
    /// (the DEK does not survive a locked-screen seizure ⇒ at-rest Tier-2 intact).
    /// `NotRunning` is NOT fatal — the caller ignores it (no live node_loop → no
    /// reactive path that needs gating).
    ///
    /// SEC-9 dispatch-race (accepted residual, 2026-07-15): `store.lock()`
    /// fires only when `node_loop` drains `DekLock`, therefore the DEK
    /// stays in RAM for the length of the command-dispatch window after returning from here
    /// (the bound = loop drain latency; longer under a long inbound `.await`).
    /// This is NOT an at-rest leak: writes in the window go through `seal_col` (sealed
    /// by the live DEK, Tier-2); on-disk confidentiality is identical to the post-lock spool.
    /// The remainder = marginal RAM residency of the DEK against a live RAM-extraction
    /// adversary who would equally seize the device *unlocked* (max
    /// residency); a process kill is covered by the `Zeroizing` Drop. A zero-window fix
    /// (a shared `AtomicBool` in seal/open) is disproportionate — the writes are already
    /// encrypted.
    pub async fn lock_dek(&self) -> Result<(), FfiError> {
        // First zero the FFI-side copy (sync), so that any future
        // dek_unlocked() returns DekLocked. The Mutex lock is short; replacing
        // with `Locked` drops the `Zeroizing` ⇒ the key is wiped.
        if let Ok(mut guard) = self.dek.lock() {
            *guard = DekState::Locked;
        }
        // Then signal the live node_loop (if running). NotRunning =
        // best-effort: the caller wanted the lock anyway — the heap copy is already wiped.
        let guard = self.state.lock().await;
        if let Some(state) = guard.as_ref() {
            state
                .commands_tx
                .try_send(CoreCommand::DekLock)
                .map_err(|e| match e {
                    mpsc::error::TrySendError::Full(_) => {
                        FfiError::Transport("command buffer full".to_string())
                    }
                    mpsc::error::TrySendError::Closed(_) => FfiError::NotRunning,
                })?;
        }
        Ok(())
    }

    /// SEC-9: APPLOCK unlock — restore the DEK and unlock the live Store.
    /// The caller passes the DEK as bytes (Kotlin re-unseals it from the Keystore). Length
    /// exactly 32 = AES-256 (red line); any other size → Err.
    pub async fn unlock_dek(&self, dek: Vec<u8>) -> Result<(), FfiError> {
        // SEC-4-cleanup #2: wrap the FFI input in Zeroizing, so that the Vec
        // heap buffer is zeroized on drop (the FFI-border plaintext DEK).
        let dek = Zeroizing::new(dek);
        let dek_arr = <[u8; 32]>::try_from(dek.as_slice())
            .map_err(|_| FfiError::InvalidArgument("SEC-9 DEK must be exactly 32 bytes".into()))?;
        // First restore the FFI-side copy (sync), so that dek_copy()
        // returns Some.
        if let Ok(mut guard) = self.dek.lock() {
            *guard = DekState::Unlocked(Zeroizing::new(dek_arr));
        }
        // Then signal the live node_loop. NotRunning = best-effort.
        // PROD-FFI-DROP-PATHS: reliable `send().await`, NOT `try_send` — losing
        // DekUnlock on a full buffer would leave the store locked ⇒ dropping all
        // inbound. node_loop drains commands_rx independently of `self.state`
        // (we hold it here) ⇒ backpressure, without deadlock.
        let guard = self.state.lock().await;
        if let Some(state) = guard.as_ref() {
            state
                .commands_tx
                .send(CoreCommand::DekUnlock {
                    dek: dek_arr.into(),
                })
                .await
                .map_err(|_| FfiError::NotRunning)?;
        }
        Ok(())
    }

    /// FT-net4 bug-2/7 (sealed inbound spool, M3): the Privacy toggle "Background
    /// delivery". `true` ⇒ inbound messages while the DEK is locked accumulate in the
    /// sealed spool and are delivered on unlock (`drain_inbound_spool`); `false` ⇒ the previous
    /// hard lock (drop). Android is the source of truth (prefs
    /// `KEY_BACKGROUND_DELIVERY`); re-push at every node start + on change of the
    /// toggle. Fire-and-forget, modeled on `lock_dek`; NotRunning =
    /// best-effort (the node will pick it up on the next re-push at startup).
    pub async fn set_background_delivery(&self, enabled: bool) -> Result<(), FfiError> {
        let guard = self.state.lock().await;
        if let Some(state) = guard.as_ref() {
            state
                .commands_tx
                .try_send(CoreCommand::SetBackgroundDelivery { enabled })
                .map_err(|e| match e {
                    mpsc::error::TrySendError::Full(_) => {
                        FfiError::Transport("command buffer full".to_string())
                    }
                    mpsc::error::TrySendError::Closed(_) => FfiError::NotRunning,
                })?;
        }
        Ok(())
    }

    /// MSGR-DELIVERY (SIM-FIND-8): manual retry of an undelivered message.
    ///
    /// Revives an EXISTING queue row by `send_id` — the same bubble in the
    /// UI, the same transport as the original. Previously the "Retry" button called
    /// the ordinary `send_lxmf`, so a retry of a secure message silently went out
    /// via the opportunistic path. The status will arrive as ordinary `SendReceipt` events.
    pub async fn outbox_resend(&self, send_id: String) -> Result<(), FfiError> {
        self.dispatch_command(CoreCommand::ResendOutbox { send_id })
            .await
    }

    /// MSGR-DELIVERY (SIM-FIND-8): the Privacy toggle "Resend in background" —
    /// the mirror of [`Self::set_background_delivery`] for OUTGOING messages. `true` ⇒
    /// the queue of unconfirmed messages is resent even when the app is
    /// minimized (the stored ciphertext is forwarded, the device DEK is not needed);
    /// `false` ⇒ retries wait for the app to be returned to. Android is the source of
    /// truth (prefs), re-push at node start + on change of the toggle.
    /// Fire-and-forget, like its neighbour.
    pub async fn set_background_resend(&self, enabled: bool) -> Result<(), FfiError> {
        let guard = self.state.lock().await;
        if let Some(state) = guard.as_ref() {
            state
                .commands_tx
                .try_send(CoreCommand::SetBackgroundResend { enabled })
                .map_err(|e| match e {
                    mpsc::error::TrySendError::Full(_) => {
                        FfiError::Transport("command buffer full".to_string())
                    }
                    mpsc::error::TrySendError::Closed(_) => FfiError::NotRunning,
                })?;
        }
        Ok(())
    }

    /// MSGR-PROFILE: update the self status in the live announce `app_data`.
    /// Fire-and-forget, modeled on `set_background_delivery`: the command
    /// is intercepted in `node_loop`, rebuilds `announce_app_data`, and
    /// the next announce tick carries the new status to peers. Android is the source of
    /// truth (`ProfileStore`); push after node start + on editing.
    /// `NotRunning` = best-effort (the node will pick up the status on the next push).
    pub async fn set_profile_status(&self, status: String) -> Result<(), FfiError> {
        let guard = self.state.lock().await;
        if let Some(state) = guard.as_ref() {
            state
                .commands_tx
                .try_send(CoreCommand::SetProfileStatus { status })
                .map_err(|e| match e {
                    mpsc::error::TrySendError::Full(_) => {
                        FfiError::Transport("command buffer full".to_string())
                    }
                    mpsc::error::TrySendError::Closed(_) => FfiError::NotRunning,
                })?;
        }
        Ok(())
    }

    /// `TRANSPORT-BATTERY-AWARE`: push a fresh `BatteryManager` +
    /// `ConnectivityManager` reading into the gentle-relay gate
    /// (`min_node::power::PowerState`). Fire-and-forget by the same pattern
    /// as [`Self::set_background_delivery`]: `node_loop` intercepts
    /// `SetPowerState` and mutates loop-local state directly.
    ///
    /// Android is the source of truth and re-pushes periodically — a silent
    /// channel is what makes the reading go stale (`config.power
    /// .stale_after_mins`, fail-closed while stale or before the first push).
    /// `NotRunning` = best-effort (the node fail-closes until the next push
    /// lands, which is correct for "we don't know").
    pub async fn set_power_state(
        &self,
        charging: bool,
        battery_percent: u8,
        on_wifi: bool,
    ) -> Result<(), FfiError> {
        let guard = self.state.lock().await;
        if let Some(state) = guard.as_ref() {
            state
                .commands_tx
                .try_send(CoreCommand::SetPowerState {
                    charging,
                    battery_percent,
                    on_wifi,
                })
                .map_err(|e| match e {
                    mpsc::error::TrySendError::Full(_) => {
                        FfiError::Transport("command buffer full".to_string())
                    }
                    mpsc::error::TrySendError::Closed(_) => FfiError::NotRunning,
                })?;
        }
        Ok(())
    }

    /// Kotlin: a BLE peer is connected, the GATT-MTU is negotiated. `peer_id` —
    /// exactly [`ADDRESS_LEN`] bytes of the identity hash (D2; Kotlin reads
    /// the Identity char or
    /// accepts 16B as the first packet — that is how the `ble-reticulum` connect flow is built).
    pub async fn ble_peer_connected(&self, peer_id: Vec<u8>, mtu: u16) -> Result<(), FfiError> {
        let peer = ble_peer_id(&peer_id)?;
        let mtu = ble_mtu(mtu)?;
        self.push_ble_inbound(BleInbound::PeerConnected { peer, mtu })
            .await
    }

    /// Kotlin: a BLE peer is disconnected (all its addresses; identity level D2).
    pub async fn ble_peer_disconnected(&self, peer_id: Vec<u8>) -> Result<(), FfiError> {
        let peer = ble_peer_id(&peer_id)?;
        self.push_ble_inbound(BleInbound::PeerDisconnected { peer })
            .await
    }

    /// Kotlin: a raw GATT chunk from the peer (after the identity handshake).
    /// Reassembly + parse — in the core (D1: Rust owns the fragmentation).
    pub async fn ingest_ble_chunk(&self, peer_id: Vec<u8>, chunk: Vec<u8>) -> Result<(), FfiError> {
        let from = ble_peer_id(&peer_id)?;
        self.push_ble_inbound(BleInbound::Chunk { from, chunk })
            .await
    }

    /// Long-poll for an outgoing BLE chunk (core → Kotlin radio). `None` —
    /// the node is stopped / not in BLE mode (the channel is closed).
    ///
    /// **Single-consumer contract** (like [`recv_event`]): holds the lock
    /// on `ble_outbound` across the await — one Kotlin loop. The lock is taken
    /// ONLY on `ble_outbound`, not on `state` (otherwise a hanging call
    /// would deadlock `stop()`).
    ///
    /// [`recv_event`]: NodeApi::recv_event
    pub async fn recv_ble_outbound(&self) -> Option<BleOutboundChunk> {
        let mut guard = self.ble_outbound.lock().await;
        let rx = guard.as_mut()?;
        rx.recv().await.map(|o| BleOutboundChunk {
            to: o.to.to_vec(),
            chunk: o.chunk,
        })
    }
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
                FfiError::Transport("ble inbound buffer full".to_string())
            }
            mpsc::error::TrySendError::Closed(_) => FfiError::NotRunning,
        })
    }

    /// SEC-13: path of the identity file under the hashed stem. Before returning,
    /// it performs an idempotent migration of the legacy `{name}.identity`/`.seed`
    /// (rename → hashed) — once, on the first load after the upgrade.
    fn identity_path(&self, name: &str) -> Result<PathBuf, FfiError> {
        migrate_legacy_pair_if_needed(&self.config_dir, name)?;
        identity_file_path(&self.config_dir, name)
    }

    /// SEC-1: atomic write of `bytes` with mode 0600 — we write to `<path>.tmp`
    /// (0600 + fsync) and then `rename` (atomic on one filesystem). A crash during
    /// a legacy→sealed migration will NOT leave a truncated/broken key file (read-
    /// legacy-then-overwrite is a dangerous step; tmp+rename makes it safe).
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
    /// otherwise 64B legacy plaintext). If the file is legacy and a DEK is set — silently
    /// migrate (re-seal atomically, `tracing::info!`): once, on
    /// the first launch after the upgrade.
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
            let bytes = unseal_file(path, &buf, dek, ID_AT_REST_DOMAIN, ID_AT_REST_PLACE)?;
            let arr = <[u8; 64]>::try_from(bytes.as_slice()).map_err(|_| {
                FfiError::Identity(format!("sealed identity bad len {}", bytes.len()))
            })?;
            return Ok(PrivateIdentity::from_private_bytes(&arr));
        }
        // legacy plaintext: exactly 64B (X25519||Ed25519).
        let arr = <[u8; 64]>::try_from(buf.as_slice())
            .map_err(|_| FfiError::Identity(format!("identity bad size {}", buf.len())))?;
        let id = PrivateIdentity::from_private_bytes(&arr);
        if let Some(dek) = dek_opt.as_ref() {
            // SEC-4: see the id_priv binding above.
            let id_priv = id.private_bytes();
            let blob = at_rest::seal(&id_priv[..], dek, ID_AT_REST_DOMAIN, ID_AT_REST_PLACE);
            Self::atomic_write_0600(path, &blob)?;
            tracing::info!(
                path = %path.display(),
                "SEC-1: migrated legacy plaintext identity → sealed at-rest"
            );
        }
        Ok(id)
    }

    /// SEC-13: path of the sealed-entropy file under the hashed stem. Migration
    /// of the legacy `{name}.seed` goes together with `.identity` (via
    /// `migrate_legacy_pair_if_needed`); a separate rename is not needed here.
    fn seed_path(&self, name: &str) -> Result<PathBuf, FfiError> {
        migrate_legacy_pair_if_needed(&self.config_dir, name)?;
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
mod backup_tests {
    //! IDEXPORT #3 — private helpers (codec + force-strong). Public
    //! The FFI flow (export→parse→apply) is covered by `tests/backup_roundtrip.rs`.
    use super::*;

    fn ent() -> [u8; mnemonic::ENTROPY_LEN] {
        let mut e = [0u8; mnemonic::ENTROPY_LEN];
        for (i, b) in e.iter_mut().enumerate() {
            *b = (i as u8).wrapping_mul(7).wrapping_add(3);
        }
        e
    }

    #[test]
    fn backup_passphrase_policy_floor() {
        // Policy floor: exactly 12 characters, exactly 2 classes.
        assert!(ensure_strong_backup_passphrase("abcdefghijk1").is_ok());
        // 11 characters — one step below the floor.
        assert!(ensure_strong_backup_passphrase("abcdefghij1").is_err());
        // 12+ characters, but ONE class.
        assert!(ensure_strong_backup_passphrase("abcdefghijkl").is_err());
        // ...and the same, grown to 20 — a phrase of words, the requirement lifted.
        assert!(ensure_strong_backup_passphrase("horsebatterystapleclip").is_ok());
        // 19 characters of one class — one character below the lifting threshold.
        assert!(ensure_strong_backup_passphrase("abcdefghijklmnopqrs").is_err());
        // The relaxation compared with the former >=14/>=3 — deliberate and verifiable:
        // the former policy rejected these two, the current one accepts them.
        assert!(ensure_strong_backup_passphrase("Abc1!Abc1!Abc").is_ok());
        assert!(ensure_strong_backup_passphrase("Abcdefghijklmn").is_ok());
        // Length is counted in characters (Unicode), not in bytes.
        assert!(ensure_strong_backup_passphrase("Пароль1!Пароль").is_ok());
        assert!(ensure_strong_backup_passphrase("Пароль12").is_err());
        // Classes are Unicode-aware and a space is a symbol, as in Kotlin:
        // Cyrillic lowercase is still lowercase, not a second class.
        assert!(ensure_strong_backup_passphrase("abcdefпароль").is_err());
        assert!(ensure_strong_backup_passphrase("Парольпароль").is_ok());
        assert!(ensure_strong_backup_passphrase("horse battery clip").is_ok());
    }

    /// `BACKUP-PASS-NO-DICTIONARY-CHECK`: a common word padded with digits
    /// and symbols up to the floor is refused. The arms mirror Kotlin's
    /// `BackupPasswordPolicyTest::decorated_common_word_is_rejected`.
    #[test]
    fn backup_passphrase_rejects_decorated_common_word() {
        for weak in [
            "Password1234",
            "Parol12345!!",
            "qwerty123456",
            "!!Iloveyou2026",
            "gfhjkm123456",
        ] {
            assert!(ensure_strong_backup_passphrase(weak).is_err(), "{weak}");
        }
        // The root must be the whole word, not a part of a longer phrase.
        for fine in [
            "password manager 2026",
            "S3cure-Backup-Pass!2026",
            "Пароль1!Пароль",
            "horse battery clip",
        ] {
            assert!(ensure_strong_backup_passphrase(fine).is_ok(), "{fine}");
        }
    }

    #[test]
    fn bundle_roundtrips_with_and_without_db() {
        let e = ent();
        let dek = [0x42u8; 32];
        for db in [&b""[..], &b"sqlite-bytes-here"[..]] {
            let blob = backup_bundle_encode(&e, &dek, "alice", db).unwrap();
            let p = backup_bundle_decode(&blob).unwrap();
            assert_eq!(&p.entropy[..], &e[..]);
            assert_eq!(p.dek, dek);
            assert_eq!(p.name, "alice");
            assert_eq!(p.db, db);
        }
    }

    #[test]
    fn bundle_v2_roundtrips_with_32byte_entropy() {
        // SEC-17: V2 layout — `ver(2) || entropy_len(1) || entropy(N)
        // || dek(32) || name_len(u16) || name || db`. Decode is invariant
        // to length; encode is determined by entropy.len().
        let mut e32 = [0u8; mnemonic::ENTROPY_LEN_HS];
        for (i, b) in e32.iter_mut().enumerate() {
            *b = (i as u8).wrapping_mul(11).wrapping_add(5);
        }
        let dek = [0x77u8; 32];
        let blob = backup_bundle_encode(&e32, &dek, "carol", b"db-bytes").unwrap();
        assert_eq!(blob[0], super::BACKUP_BUNDLE_VER_V2);
        assert_eq!(blob[1] as usize, mnemonic::ENTROPY_LEN_HS);
        let p = backup_bundle_decode(&blob).unwrap();
        assert_eq!(&p.entropy[..], &e32[..]);
        assert_eq!(p.dek, dek);
        assert_eq!(p.name, "carol");
        assert_eq!(p.db, b"db-bytes");
    }

    #[test]
    fn bundle_v1_layout_byte_identical_for_16byte_entropy() {
        // SEC-17 regression: the 12-word path must produce a byte-identical
        // pre-SEC-17 V1 layout (otherwise backups created by users
        // before the upgrade will not match on load). Contract: the first byte = 1
        // (not 2); followed by 16 bytes of entropy WITHOUT an entropy_len byte.
        let e = ent();
        let dek = [0x42u8; 32];
        let blob = backup_bundle_encode(&e, &dek, "alice", b"x").unwrap();
        assert_eq!(blob[0], super::BACKUP_BUNDLE_VER_V1);
        assert_eq!(&blob[1..1 + mnemonic::ENTROPY_LEN], &e[..]);
    }

    #[test]
    fn bundle_encode_rejects_bad_entropy_len() {
        // PROD-FFI-PANIC: an unsupported entropy length → `Err`, not `panic!`
        // (a panic at the boundary is caught, but arrives as an `InternalException`).
        let dek = [0x42u8; 32];
        let bad = [0u8; 24]; // neither 16 (V1) nor 32 (V2)
        assert!(matches!(
            backup_bundle_encode(&bad, &dek, "alice", b"x").unwrap_err(),
            FfiError::InvalidArgument(_)
        ));
    }

    #[test]
    fn bundle_decode_rejects_bad_inputs() {
        let e = ent();
        let dek = [1u8; 32];
        let good = backup_bundle_encode(&e, &dek, "bob", b"x").unwrap();

        // truncated V1 header
        assert!(matches!(
            backup_bundle_decode(&good[..BACKUP_BUNDLE_HEAD_V1 - 1]).unwrap_err(),
            FfiError::InvalidArgument(_)
        ));
        // unsupported version
        let mut bad_ver = good.clone();
        bad_ver[0] = 0xFF;
        assert!(matches!(
            backup_bundle_decode(&bad_ver).unwrap_err(),
            FfiError::InvalidArgument(_)
        ));
        // name_len > BACKUP_NAME_MAX (anti-DoS)
        let mut huge = good.clone();
        let nl_off = 1 + mnemonic::ENTROPY_LEN + 32;
        huge[nl_off..nl_off + 2].copy_from_slice(&((BACKUP_NAME_MAX as u16) + 1).to_be_bytes());
        assert!(matches!(
            backup_bundle_decode(&huge).unwrap_err(),
            FfiError::InvalidArgument(_)
        ));
        // a name with a path separator is rejected (path traversal)
        let evil = backup_bundle_encode(&e, &dek, "../escape", b"").unwrap();
        assert!(matches!(
            backup_bundle_decode(&evil).unwrap_err(),
            FfiError::InvalidArgument(_)
        ));
    }
}

#[cfg(test)]
mod at_rest_file_tests {
    use super::*;

    /// "v1 identity" sealed by the v1 writer under DEK `[0x3D; 32]` and the
    /// identity domain; opened by the pre-v2 reader when it was taken.
    const V1_IDENTITY: &str = "4d4e4b3101b8d948b0c1cf1677039069a8f6a4cadda4e7b24cb2d0d2def70df17f5f646f367cf653c4e08e13a18a922ebb5cb6ac2e53270abb66bf46f68faddcf33a3e548f";

    #[test]
    fn a_version_1_file_opens_once_and_is_rewritten_as_version_2() {
        let dek = [0x3Du8; 32];
        let dir = std::env::temp_dir().join(format!(
            "min-ffi-at-rest-{}-{}",
            std::process::id(),
            rand::random::<u64>()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("v1.identity");
        let v1 = hex::decode(V1_IDENTITY).unwrap();
        std::fs::write(&path, &v1).unwrap();

        let plain = unseal_file(&path, &v1, &dek, ID_AT_REST_DOMAIN, ID_AT_REST_PLACE).unwrap();
        assert_eq!(plain, b"v1 identity");

        let rewritten = std::fs::read(&path).unwrap();
        assert!(!at_rest::is_legacy_v1(&rewritten), "file left as v1");
        assert_eq!(
            at_rest::unseal(&rewritten, &dek, ID_AT_REST_DOMAIN, ID_AT_REST_PLACE).unwrap(),
            b"v1 identity"
        );
        // The rewritten file is bound to its place: the mnemonic slot rejects it.
        assert!(
            at_rest::unseal(&rewritten, &dek, ID_AT_REST_DOMAIN, MNEMONIC_AT_REST_PLACE).is_err()
        );
        std::fs::remove_dir_all(&dir).ok();
    }
}

#[cfg(test)]
mod intro_card_error_tests {
    //! `ONBOARD-1`: the UI tells an expired card apart from a broken one only
    //! by the FFI variant, so the mapping is the whole contract.
    use super::*;
    use min_node::pq_bundle_session::IntroCardError;

    #[test]
    fn expired_intro_card_gets_its_own_variant() {
        let err = intro_card_error_to_ffi(IntroCardError::Expired {
            valid_until: 1,
            grace: 2,
            now: 10,
        });
        assert!(matches!(err, FfiError::IntroCardExpired(_)), "{err:?}");
    }

    #[test]
    fn card_rejections_stay_invalid_argument() {
        let mapped = intro_card_error_to_ffi(IntroCardError::Malformed("short".into()));
        assert!(matches!(mapped, FfiError::InvalidArgument(_)), "{mapped:?}");
    }

    /// TASK-190: a failed local write is not a bad card; the UI tells them
    /// apart only by the variant.
    #[test]
    fn local_store_failure_is_not_a_card_rejection() {
        let mapped = intro_card_error_to_ffi(IntroCardError::Store("disk".into()));
        assert!(matches!(mapped, FfiError::Store(_)), "{mapped:?}");
    }
}

#[cfg(test)]
mod width_tests {
    //! WIDTH-DRIFT S2: FFI export of the address width. Non-circular: it is checked against
    //! `min_identity::ADDRESS_LEN`, not against a numeric literal.
    use super::*;

    #[test]
    fn address_len_export_matches_identity_constant() {
        assert_eq!(address_len() as usize, ADDRESS_LEN);
    }

    #[test]
    fn ble_peer_id_accepts_exactly_exported_width() {
        // The width Kotlin gets from `address_len()` must be the same
        // as what BLE reception accepts. Previously Kotlin sent 16B → InvalidArgument.
        let n = address_len() as usize;
        assert!(ble_peer_id(&vec![0u8; n]).is_ok());
        assert!(ble_peer_id(&vec![0u8; n - 1]).is_err());
        assert!(ble_peer_id(&vec![0u8; n + 1]).is_err());
    }
}

#[cfg(test)]
mod roster_dest_hash_tests {
    //! ROSTER-DESTHASH: the address by which the UI addresses the roster's wire signals.
    //! Non-circular: the expected value is built by an independent path
    //! (`Destination::single_input`), not by the same helper.
    use super::*;

    fn lxmf_dest_of(id: &PrivateIdentity) -> String {
        Destination::single_input(&id.public(), LXMF_APP, LXMF_ASPECTS)
            .unwrap()
            .hex_hash()
    }

    #[test]
    fn dest_hash_is_lxmf_delivery_dest_not_identity_hash() {
        let id = PrivateIdentity::generate();
        let got = lxmf_dest_hash_hex(&id.public_hybrid_bytes()).unwrap();

        assert_eq!(got, lxmf_dest_of(&id), "address = LXMF delivery-dest");
        assert_eq!(got.len(), ADDRESS_LEN * 2);
        // Counter-example to the dead Kotlin mirror: it computed the identity hash
        // (`SHA-256(pubkey)[..ADDRESS_LEN]`). A value of the same width, but in
        // path_table it is absent — the signal would go "nowhere", and the compiler
        // would not catch the substitution (both are `[u8; ADDRESS_LEN]`).
        assert_ne!(
            got,
            id.public().hex_hash(),
            "identity hash is NOT an address",
        );
    }

    #[test]
    fn dest_hash_rejects_core_only_identity() {
        // A core-only (64B) identity is not bound to ML-DSA ⇒ its `hash()` is not an address
        // (see the `PublicIdentity::hash` doc). It cannot silently compute "something".
        let id = PrivateIdentity::generate();
        assert!(lxmf_dest_hash_hex(&id.public().to_bytes()).is_err());
    }

    #[test]
    fn roster_records_carry_addressable_dest_hash() {
        // Through the store: both the owner and the member record return a ready address.
        let owner = PrivateIdentity::generate();
        let member = PrivateIdentity::generate();
        let store = min_store::Store::open_in_memory().unwrap();
        let rid = store
            .roster_create(
                &owner.public_hybrid_bytes(),
                "ch",
                RosterPolicy::Group,
                1_000,
            )
            .unwrap();
        store
            .roster_add_member(
                &rid,
                &member.public_hybrid_bytes(),
                RosterRole::Member,
                2_000,
            )
            .unwrap();

        let row = store.roster_get(&rid).unwrap().unwrap();
        let info = row_to_info(&row).unwrap();
        assert_eq!(info.owner_dest_hash_hex, lxmf_dest_of(&owner));
        // Key material and address are fields of different lengths; confusing them and
        // was the defect (the UI took the identity hex for the address).
        assert_eq!(
            info.owner_identity_hex.len(),
            min_identity::HYBRID_PUBLIC_LEN * 2,
        );

        // `roster_create` adds the owner as a member itself ⇒ we look for exactly the invitee.
        let members = store.roster_list_members(&rid).unwrap();
        let m = members
            .iter()
            .find(|m| m.member_identity == member.public_hybrid_bytes())
            .expect("invited member in the list");
        let dest = lxmf_dest_hash_hex(&m.member_identity).unwrap();
        assert_eq!(dest, lxmf_dest_of(&member));
    }

    #[test]
    fn wire_member_identity_is_core_64_from_either_form() {
        // The receiving side (`min-node::parse_member_identity_hex`) parses exactly
        // 128 hex; the store returns a hybrid 4032 — normalization must be here.
        let id = PrivateIdentity::generate();
        let core_hex = hex::encode(id.public().to_bytes());
        let hybrid_hex = hex::encode(id.public_hybrid_bytes());

        assert_eq!(wire_member_identity_hex(&hybrid_hex).unwrap(), core_hex);
        assert_eq!(wire_member_identity_hex(&core_hex).unwrap(), core_hex);
        assert_eq!(
            wire_member_identity_hex(&hybrid_hex).unwrap().len(),
            min_identity::CORE_PUBLIC_LEN * 2,
        );
        assert!(wire_member_identity_hex("aabb").is_err());
    }
}

#[cfg(test)]
mod waiting_peer_pair_tests {
    //! `OFFLINE-WAIT-NOT-DURABLE`: reading by the PAIR (status + mark).
    //!
    //! The `waiting_peer_since_ms` mark is cleared on exactly one transition —
    //! the hand-off is assembled. On terminal exits (delivered, parked on the node,
    //! died) nobody clears it: an extra UPDATE on every success would cost
    //! more than a condition in one function. So a status without a mark lies
    //! just as a mark without a status does, and both halves are needed here.
    use super::*;
    use min_store::outbox::Status;

    #[test]
    fn a_waiting_row_is_told_apart_from_a_sending_one() {
        // The defect itself: both rows are `in_flight`, only the mark tells them apart.
        assert_eq!(map_status(Status::InFlight, None), MsgStatus::Sending);
        assert_eq!(
            map_status(Status::InFlight, Some(1)),
            MsgStatus::WaitingForPeer
        );
        // `pending` — the same pair on the other side of the queue tick.
        assert_eq!(map_status(Status::Pending, None), MsgStatus::Sending);
        assert_eq!(
            map_status(Status::Pending, Some(1)),
            MsgStatus::WaitingForPeer
        );
    }

    #[test]
    fn a_stale_mark_never_outvotes_a_terminal_status() {
        // This very case happens in reality: a letter waited for the addressee,
        // then arrived, and the mark was left lying there.
        for terminal in [
            Status::DeliveredPacket,
            Status::DeliveredLxmf,
            Status::StoredOnNode,
            Status::Dead,
        ] {
            assert_eq!(
                map_status(terminal, Some(1)),
                map_status(terminal, None),
                "mark survived the terminal status and overrode it"
            );
        }
    }
}

#[cfg(test)]
// Printing here is a note on the EXECUTION of the measurement (which branch the loader took),
// not a debug trace in the library; the workspace lint `print_stdout` is lifted
// specifically for this module.
#[allow(clippy::print_stdout)]
mod ifac_two_segment_android_path_tests {
    //! The measurement for `IFAC-SEGMENT-CHOSEN-AT-RANDOM`: what the NODE receives on
    //! the Android path when `config.toml` has two IFAC segments.
    //!
    //! The instrument is set on `NodeApi::load_config_reporting` — exactly the
    //! function through which the config arrives in `prepare_node` and in
    //! `ble_power_mode`. The question is not "does it crash" but "which config arrived": it
    //! catches ANY parse error and substitutes it with the default, so the refusal
    //! of `load_or_default` does not propagate upward.
    //!
    //! ⚠️ **The fallback is the same, but it no longer stays silent.** The fork
    //! `FFI-CONFIG-ERRORS-SWALLOWED` was decided on 2026-09-01: option 3,
    //! "say it in the interface"; fail-closed rejected ("refusing to start
    //! at all — may be the wrong fix"). So the default substitution
    //! remains, and the third half of the arm requires that on the SAME scene the fact
    //! of substitution is visible from outside — via [`NodeApi::config_fallback`].
    //! If the message is removed, the arm turns red.
    //!
    //! **Measurement on `cbfd654`, 10 runs per state:**
    //!
    //! | state | `branch` | `delivered_sections` | `ifac` | runs |
    //! |---|---|---|---|---|
    //! | before `validate_ifac` | `Ok`  | 2 | `on` (segment chosen by a coin toss) | 10/10 |
    //! | after              | `Err` | 0 | `off` (all IFAC removed)         | 10/10 |
    //!
    //! **Contrast with `min-cli` (`main.rs:185`):** there the same refusal goes through
    //! `?`, and the node does NOT start. The discriminator was removed by the control on ONE
    //! segment —
    //! with one config it passes through and the crash happens later, on the missing
    //! identity; with two, the crash happens at the config gate. That is,
    //! the cure reaches its goal on the CLI and does not reach it on Android.
    //!
    //! **Why this is not on fire:** such a `config.toml` the app itself cannot produce.
    //! `android/app/src/main/kotlin/org/min/android/NodeConfig.kt:38-54`
    //! (`toml()`) emits exactly two sections — `[propagation]` and `[transport]`;
    //! there is no `[interface.*]` section at all (`grep -c 'interface\.'` = 0), and
    //! `write()` (`:57-58`) overwrites the file ENTIRELY via `writeText`.
    //! The text is frozen on both sides: `NodeConfigTest.toml_matches_rust_contract`
    //! and `min_node::config::tests::android_writer_toml_parses`. Without root,
    //! `filesDir` cannot be edited from outside.
    use super::*;

    /// Scene: two interfaces, both with IFAC enabled.
    const TWO_IFAC_SEGMENTS: &str = r#"
[interface.wlan0]
mode = "full"
network_name = "alpha"
passphrase = "SECRET-ALPHA"

[interface.eth0]
mode = "full"
network_name = "bravo"
passphrase = "SECRET-BRAVO"
"#;

    #[test]
    fn android_load_path_with_two_ifac_segments() {
        let mut path = std::env::temp_dir();
        path.push(format!(
            "min-ffi-two-ifac-{}-{}.toml",
            std::process::id(),
            rand::random::<u64>()
        ));
        std::fs::write(&path, TWO_IFAC_SEGMENTS).expect("write scene");

        // Half 1 — which branch the loader will pick.
        let raw = min_node::config::Config::load_or_default(&path);
        let branch = if raw.is_err() { "Err" } else { "Ok" };

        // Half 2 — what ACTUALLY arrived at the node.
        let (delivered, fallback) = NodeApi::load_config_reporting(&path);
        let sections = delivered.interface.len();
        let ifac = if matches!(delivered.resolve_ifac(), Ok(Some(_))) {
            "on"
        } else {
            "off"
        };

        // The scene note — by the TEXT of the file, not via parsing: `min-ffi` does not
        // pull in `toml`, and adding a dependency for the sake of a measurement is not allowed. The
        // same
        // text is parsed into two IFAC sections by hand in `min-node`
        // (`config::tests::ifac_segments`); here it is recorded that exactly this scene
        // landed on disk.
        let scene_sections = TWO_IFAC_SEGMENTS.matches("[interface.").count();
        let scene_ifac_material = TWO_IFAC_SEGMENTS.matches("network_name = ").count();
        let on_disk = std::fs::read_to_string(&path).expect("read back");
        let _ = std::fs::remove_file(&path);

        // Half 3 — whether the substitution fact is visible from outside (the decision,
        // option 3). Before 2026-09-01 there was nothing to look at here.
        let reported = fallback
            .as_ref()
            .map(|f| f.kind.as_str())
            .unwrap_or("<silent>");

        println!(
            "FFI-ARM branch={branch} delivered_sections={sections} ifac={ifac} \
             reported={reported} \
             scene_sections={scene_sections} scene_ifac_material={scene_ifac_material}"
        );
        assert_eq!(on_disk, TWO_IFAC_SEGMENTS, "the wrong scene landed on disk");
        assert_eq!(scene_sections, 2, "scene must carry two sections");
        assert_eq!(
            scene_ifac_material, 2,
            "both sections must carry IFAC material"
        );

        // One-sided: the chain is asserted exactly in the measured fallback
        // `Err` -> default -> IFAC removed. If someone makes `min-ffi`
        // fail-closed (or returns `warn`+file) — the arm turns red, and the fallback
        // will have to be changed LOOKING AT the measurement, not silently.
        assert_eq!(
            branch, "Err",
            "two IFAC segments must be rejected by the loader"
        );
        assert_eq!(
            sections, 0,
            "Err branch replaces the config with the default — no sections remain"
        );
        assert_eq!(ifac, "off", "measured landing: IFAC removed entirely");
        assert!(
            matches!(delivered.resolve_ifac(), Ok(None)),
            "IFAC context on a substituted default must be None"
        );
        assert_eq!(
            reported, "unsupported",
            "substitution must be reported outward, not only in warn!"
        );
        let fallback = fallback.expect("checked by the line above");
        assert!(
            fallback.path.contains("min-ffi-two-ifac"),
            "message must name the file in question: {}",
            fallback.path
        );
        assert!(
            !fallback.detail.contains("SECRET-"),
            "technical reason must not carry a passphrase: {}",
            fallback.detail
        );
    }

    /// The red arm of option 3, entirely via the PRODUCTION path: `NodeApi` with this
    /// file in `config_dir`, loaded via the production exports
    /// (`new` → `load_config`, then `ble_power_mode`), reading via
    /// the exported `config_fallback`.
    ///
    /// Asserts the EXECUTION of the transition, not the absence of a crash: four
    /// states, two of which must differ, and a CONTROL — a node over
    /// a valid config must stay silent. Without a control, "said" is indistinguishable from
    /// "shouts always". Before the cure the middle step gave `None`, that is
    /// it matched the control.
    #[test]
    fn the_node_says_out_loud_that_it_ignored_the_config() {
        let broken = scene_dir("broken");
        std::fs::write(broken.join("config.toml"), TWO_IFAC_SEGMENTS).expect("write scene");
        let control = scene_dir("control");
        std::fs::write(control.join("config.toml"), "[transport]\nmode = \"on\"\n")
            .expect("write control");

        let api = NodeApi::new(broken.to_string_lossy().into_owned(), None).expect("NodeApi");
        // Step 1 — the node has not been started yet, but the question "were my
        // settings applied" already has an answer.
        let at_construction = api.config_fallback().map(|f| f.kind);
        // Step 2 — the production export, it re-reads the config itself.
        let _ = api.ble_power_mode();
        let after_load = api.config_fallback().map(|f| f.kind);

        // Step 3 — the user fixed the file, leaving one segment.
        std::fs::write(
            broken.join("config.toml"),
            "[interface.wlan0]\nmode = \"full\"\n",
        )
        .expect("fix scene");
        let _ = api.ble_power_mode();
        let after_fix = api.config_fallback().map(|f| f.kind);

        // Control — a separate node over a valid config.
        let ok_api = NodeApi::new(control.to_string_lossy().into_owned(), None).expect("NodeApi");
        let control_kind = ok_api.config_fallback().map(|f| f.kind);

        let _ = std::fs::remove_dir_all(&broken);
        let _ = std::fs::remove_dir_all(&control);

        println!(
            "FFI-ARM cfg-visible steps=4 at_construction={at_construction:?} \
             after_load={after_load:?} after_fix={after_fix:?} control={control_kind:?}"
        );

        assert_eq!(
            at_construction.as_deref(),
            Some("unsupported"),
            "node started on defaults and must say so outward"
        );
        assert_eq!(
            after_load.as_deref(),
            Some("unsupported"),
            "reloading the same file must give the same answer"
        );
        assert_eq!(
            after_fix, None,
            "a fixed file must clear the message, otherwise the banner stays forever"
        );
        assert_eq!(
            control_kind, None,
            "control: over a valid config the instrument must stay silent"
        );
    }

    /// The scene directory. A separate one for each state — `NodeApi` holds the path,
    /// not the content, and two scenes in one directory would interfere with each other.
    fn scene_dir(tag: &str) -> std::path::PathBuf {
        let mut dir = std::env::temp_dir();
        dir.push(format!(
            "min-ffi-cfgsay-{tag}-{}-{}",
            std::process::id(),
            rand::random::<u64>()
        ));
        std::fs::create_dir_all(&dir).expect("scene dir");
        dir
    }
}

#[cfg(test)]
// Printing here is a note on the EXECUTION of the discriminator (which branch returned
// the loader on each input), not a debug trace in the library;
// the workspace lint `print_stdout` is lifted specifically for this module.
#[allow(clippy::print_stdout)]
mod config_error_kind_tests {
    //! `NODE-CONFIG-ERRORS-UNTYPED`: can the CALLING side tell apart
    //! an everyday typo in `config.toml` from a config that asks for
    //! something unsupported — by the VALUE of the error, not by a substring of its text.
    //!
    //! The discriminator is needed BEFORE the fork `FFI-CONFIG-ERRORS-SWALLOWED`:
    //! fail-closed on all errors immediately runs into "an everyday typo must not
    //! block the node from starting", while `warn`+default leaves the measured
    //! regression (`ifac_two_segment_android_path_tests`). This arm does NOT
    //! decide the fork and does NOT touch the fallback: it shows exactly what there
    //! now is to decide it with.
    //!
    //! The instrument is set on `NodeApi::config_error_kind` — the same function through
    //! which the production `load_config_reporting` prints `kind` in `warn!`, and
    //! puts it into [`ConfigFallback::kind`] for the screen. That is,
    //! the arm measures the production parse, not its own copy of `match`.
    use super::*;
    use min_node::config::ConfigError;

    /// Input 1 — **a typo**: the section is named `[trasnport]`. The file is valid
    /// TOML, but `deny_unknown_fields` rejects it: exactly an everyday slip
    /// of the fingers, because of which the node is not obliged to refuse to start.
    const TYPO_SCENE: &str = "[trasnport]\nmode = \"on\"\n";

    /// Input 2 — **unsupported**: two IFAC segments. Not a single typo,
    /// the file parses in full, but asks for what the node cannot do
    /// (`Config::validate_ifac`, `3c56ab7`).
    const UNSUPPORTED_SCENE: &str = r#"
[interface.wlan0]
mode = "full"
network_name = "alpha"

[interface.eth0]
mode = "full"
network_name = "bravo"
"#;

    /// Control — a valid config. Without it, "both inputs gave Err" is not distinguishable
    /// from a broken instrument (for example a miss by path: a nonexistent path
    /// `load_or_default` returns `Ok(default)`).
    const VALID_SCENE: &str = "[transport]\nmode = \"on\"\n";

    fn write_scene(tag: &str, body: &str) -> std::path::PathBuf {
        let mut path = std::env::temp_dir();
        path.push(format!(
            "min-ffi-cfgkind-{tag}-{}-{}.toml",
            std::process::id(),
            rand::random::<u64>()
        ));
        std::fs::write(&path, body).expect("write scene");
        path
    }

    /// Run the scene through the production loader and classify it with the production
    /// discriminator. `Ok` is returned as `"ok"`, so that the control is counted by the same
    /// counter as the refusals.
    fn kind_of(tag: &str, body: &str) -> &'static str {
        let path = write_scene(tag, body);
        let loaded = min_node::config::Config::load_or_default(&path);
        let _ = std::fs::remove_file(&path);
        match loaded {
            Ok(_) => "ok",
            Err(e) => NodeApi::config_error_kind(&e),
        }
    }

    #[test]
    fn caller_tells_typo_from_unsupported() {
        let typo = kind_of("typo", TYPO_SCENE);
        let unsupported = kind_of("unsupported", UNSUPPORTED_SCENE);
        let control = kind_of("valid", VALID_SCENE);

        println!("ARM cfg-kind scenes=3 typo={typo} unsupported={unsupported} control={control}");

        assert_eq!(control, "ok", "control: a valid config must load");
        assert_eq!(typo, "malformed", "typo in the file");
        assert_eq!(
            unsupported, "unsupported",
            "the file asks for something the node cannot do"
        );
        assert_ne!(
            typo, unsupported,
            "no discriminator: two different cases are indistinguishable to the caller"
        );
    }

    /// The discriminator must work by VALUE, not by text. The arm takes
    /// the variant directly: changing the wording of the message does not affect it.
    #[test]
    fn discriminator_is_the_variant_not_the_text() {
        let path = write_scene("variant", UNSUPPORTED_SCENE);
        let err = min_node::config::Config::load_or_default(&path)
            .expect_err("two IFAC segments must be rejected");
        let _ = std::fs::remove_file(&path);

        let matched = matches!(err, ConfigError::Unsupported { .. });
        println!("ARM cfg-kind variant matched={matched}");
        assert!(
            matched,
            "variant `Unsupported` does not reach the caller: {err}"
        );
    }
}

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
mod ffi_panic_barrier_tests {
    //! `RELEASE-ABORT-MAKES-CATCH-UNWIND-INERT`: the `PROD-FFI-PANIC` barrier.
    //!
    //! **What is proved here.** Not "unwind is enabled" (this is a claim about
    //! configuration, and it says nothing about behaviour), but: a panic
    //! that happened INSIDE a call across the FFI boundary comes out as a status,
    //! the process keeps living and counts the assertions after the call.
    //!
    //! **Why the barrier is enumerating, not selective.** The wrapper around the body
    //! is placed not by a human but by a macro: `#[uniffi::export]` expands into
    //! `::uniffi::rust_call(call_status, || { … })`
    //! (`uniffi_macros-0.32.2/src/export/scaffolding.rs:250`; for async the same
    //! call polls the future, `rustfuture/future.rs:96`), and `rust_call` is
    //! `panic::catch_unwind` (`uniffi_core-0.32.2/src/ffi/rustcalls.rs:207`).
    //! An export WITHOUT the barrier cannot be written: the barrier comes with the
    //! attribute. So here there is no list of exports (it will go stale by the
    //! next one), but a probe of the mechanism plus a tripwire on the one thing by which
    //! this mechanism is de-energised at once — `panic` in `[profile.release]`.
    //!
    //! **Counter of what was examined (taken by a command, does not live in the test):**
    //! `grep -c '#\[uniffi::export\]' crates/min-ffi/src/lib.rs` and the parse of
    //! the blocks gave 7 free functions + 85 `NodeApi` methods = 92 exports;
    //! all 92 have one and the same wrapper, which comes from the macro.
    use super::*;
    use uniffi::RustCallStatusCode;

    /// The red arm. Asserts the EXECUTION of the transition: `reached_after_call`
    /// is printed only if the line after the call was executed at all, and
    /// `code=2` occurs exactly on a panic — success gives `0`, an `Err` from the body gives
    /// `1`. Before the cure (`panic = "abort"`) this call did not return at all:
    /// the process died inside, and there would have been no one to print.
    #[test]
    fn a_panic_inside_an_export_leaves_the_border_as_a_status() {
        let mut status = uniffi::RustCallStatus::default();

        // The very symbol that Kotlin calls: generated by the macro for
        // `ffi_panic_barrier_probe`, not written here by hand.
        let returned = uniffi_min_ffi_fn_func_ffi_panic_barrier_probe(&mut status);

        let code = match status.code {
            RustCallStatusCode::Success => 0,
            RustCallStatusCode::Error => 1,
            RustCallStatusCode::UnexpectedError => 2,
            RustCallStatusCode::Cancelled => 3,
        };
        // `error_buf` on this branch is the serialized message string
        // (`rustcalls.rs:228-240`), owned by the caller.
        let buf = std::mem::ManuallyDrop::into_inner(status.error_buf);
        let message = String::from_utf8(buf.destroy_into_vec()).expect("message is UTF-8");

        println!(
            "ARM ffi-panic-barrier reached_after_call=1 code={code} returned={returned} \
             marker_in_message={}",
            message.contains(PANIC_BARRIER_MARKER)
        );

        assert_eq!(
            code, 2,
            "panic must come back as UnexpectedError, not as success/Err"
        );
        assert!(
            message.contains(PANIC_BARRIER_MARKER),
            "status carries a foreign message, so the caught panic is not ours: {message}"
        );
        assert_eq!(
            returned, 0,
            "on panic FfiDefault is returned, not garbage from the unfinished body"
        );
    }

    /// A literal tripwire on the single lever that de-energises all 92 barriers
    /// at once. It guards the VALUE in `[profile.release]`, not the name of the setting:
    /// whoever restores `abort` will see red here, not in debugging a process death
    /// on the device. The test reads the file, because `cfg!` knows nothing about the profile
    /// of the caller — tests are always built with unwind
    /// (cargo ignores `panic` for the test profile), and any check "from inside"
    /// would answer `unwind` even with `abort` in the file.
    #[test]
    fn the_release_profile_still_unwinds() {
        let manifest = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("..")
            .join("..")
            .join("Cargo.toml");
        let text = std::fs::read_to_string(&manifest).expect("workspace Cargo.toml");

        let release = text
            .split("[profile.release]")
            .nth(1)
            .expect("section [profile.release] disappeared from the manifest");
        // The section ends at the next table header at the start of a line.
        let release = match release.find("\n[") {
            Some(i) => &release[..i],
            None => release,
        };
        let panic_lines: Vec<&str> = release
            .lines()
            .map(str::trim)
            .filter(|l| l.starts_with("panic"))
            .collect();

        println!(
            "ARM release-profile panic_lines={} value={:?}",
            panic_lines.len(),
            panic_lines.first()
        );

        assert_eq!(
            panic_lines.len(),
            1,
            "[profile.release] must contain exactly one panic line: {panic_lines:?}"
        );
        assert_eq!(
            panic_lines[0], "panic = \"unwind\"",
            "PROD-FFI-PANIC: `abort` disables catch_unwind across the whole tree — both the min-ratchet shields and the UniFFI barrier on every export"
        );
    }
}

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
#[cfg(test)]
mod event_channel_closed_tests {
    use super::*;

    /// `NodeApi` without runtime/identity — suitable only when `recv_event`
    /// is called on the test's own runtime (`rt.block_on`), not via
    /// `self.runtime`/`finalize_start`.
    fn bare_api() -> NodeApi {
        NodeApi {
            config_dir: PathBuf::new(),
            dek: std::sync::Mutex::new(DekState::Absent),
            runtime: std::sync::Mutex::new(None),
            state: Mutex::new(None),
            events_rx: Mutex::new(None),
            receipts_rx: Mutex::new(None),
            ble_inbound: Mutex::new(None),
            ble_outbound: Mutex::new(None),
            metrics: Arc::new(Metrics::default()),
            config_fallback: std::sync::Mutex::new(None),
            propagation_node_hex: std::sync::Mutex::new(None),
        }
    }

    /// META-1: the delivery node hash from the app overrides `config.toml`,
    /// blank turns it off, and no override leaves the file's value (CLI).
    #[test]
    fn propagation_node_hex_overrides_config_file() {
        let from_file = || min_node::config::Config {
            propagation: min_node::config::PropagationConfig {
                node_dest_hex: Some("aa".into()),
                ..Default::default()
            },
            ..Default::default()
        };
        let api = bare_api();
        let hex_of = |api: &NodeApi| {
            api.with_app_overrides(from_file())
                .propagation
                .node_dest_hex
        };

        assert_eq!(
            hex_of(&api).as_deref(),
            Some("aa"),
            "no override: file decides"
        );
        api.set_propagation_node_hex(Some("  bb ".into()));
        assert_eq!(hex_of(&api).as_deref(), Some("bb"));
        api.set_propagation_node_hex(Some("  ".into()));
        assert_eq!(hex_of(&api), None, "blank turns the offline leg off");
        api.set_propagation_node_hex(None);
        assert_eq!(hex_of(&api).as_deref(), Some("aa"));
    }

    /// The red arm. Asserts the EXECUTION of the transition: `recv_event` must
    /// return (not hang until the timeout) and return `Err` when the task in
    /// the place of `node_loop` panics BEFORE anyone has called `stop()`.
    /// On the previous code (`RunState` with keep-alive `events_tx`/`receipts_tx`)
    /// the outer `timeout` expires — the task's panic does not close the channel in any way,
    /// because the second clone of each sender outlives it in `RunState`.
    #[test]
    fn recv_event_reports_node_loop_death_before_stop() {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .worker_threads(2)
            .build()
            .expect("test-bench runtime");

        rt.block_on(async {
            let api = bare_api();

            let (events_tx, events_rx) = mpsc::channel::<CoreEvent>(EVENTS_BUFFER);
            let (receipts_tx, receipts_rx) = mpsc::unbounded_channel::<CoreEvent>();
            let (commands_tx, _commands_rx) = mpsc::channel::<CoreCommand>(COMMANDS_BUFFER);
            let cancel = CancellationToken::new();

            // A stand-in for node_loop: holds exactly the clones that a
            // real one would (via `EventSink` in `finalize_start`), and crashes —
            // without network/identity/transport, which the subject of the test does not need.
            let join = tokio::spawn(async move {
                let _keep_channels_open_until_panic = (events_tx, receipts_tx);
                panic!("simulated node_loop crash — event_channel_closed_tests");
                #[allow(unreachable_code)]
                Ok::<(), std::convert::Infallible>(())
            });

            *api.events_rx.lock().await = Some(events_rx);
            *api.receipts_rx.lock().await = Some(receipts_rx);
            *api.state.lock().await = Some(RunState {
                cancel,
                join,
                commands_tx,
            });

            let result = tokio::time::timeout(std::time::Duration::from_secs(5), api.recv_event())
                .await
                .expect(
                    "recv_event hung — did not notice the death of the task (PANIC-IN-BACKGROUND-TASK-IS-SILENT)",
                );

            match result {
                Err(FfiError::Transport(msg)) => {
                    assert!(
                        msg.contains("panicked"),
                        "message must name the panic, not replace it: {msg}"
                    );
                }
                other => panic!("expected Err(FfiError::Transport(..)) with a panic, got {other:?}"),
            }

            // `state` has already been taken by `event_channel_closed`: a repeated call must not
            // report the same death again (otherwise Kotlin would see
            // an endless stream of errors instead of one terminal
            // signal) — it either quietly receives `Ok(None)` (channel closed,
            // `state` empty), or expires by timeout (the same thing, by another
            // instrument).
            let second =
                tokio::time::timeout(std::time::Duration::from_millis(200), api.recv_event()).await;
            assert!(
                !matches!(second, Ok(Err(_))),
                "second recv_event repeated the error instead of Ok(None)/timeout: {second:?}"
            );
        });
    }
}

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
mod store_open_boundary_tests {
    const LIB_RS: &str = include_str!("lib.rs");

    /// The name of this module, literally — the boundary by which ITS OWN
    /// text is cut off before the count. Without the slice the count would include itself:
    /// the prose above and the test literals `the_parser_itself_finds_…` inevitably
    /// name the sought substrings, in order to describe and check the parse.
    const SELF_MARKER: &str = "mod store_open_boundary_tests";

    /// The known number of direct openings on 2026-09-14 (PREKEY-ROTATION S2: +1,
    /// `intro_card_export`; 30 on 2026-09-10) (`self.open_store(` +
    /// `min_store::Store::open(`, outside comments, outside this module) —
    /// includes the `open_store` implementation itself (one `min_store::Store::open(`
    /// in its body). Taken by the instrument (`direct_store_open_site_count_is_pinned`
    /// is itself the instrument) — 31 from an oral estimate did not match it, even from
    /// the first try (two different grep patterns were confused), corrected by measurement.
    ///
    /// 2026-09-26, CHANNEL-S4: +2, `channels_discovered` (read) and
    /// `channel_introduce` (write). `NodeLoopState` holds no mirror of
    /// `channel_discovered`: the loop writes the table straight through
    /// (`recv_announce`, `node/channel.rs::record_found`), and neither of its
    /// upserts touches `introduced`, the only column the FFI write sets on a
    /// known row — no field to go stale, no lost update.
    ///
    /// 2026-10-08, TASK-177: +3. `rollback_anchor` (read) and
    /// `set_rollback_anchor` (write) touch only the `rollback_anchor` table,
    /// which `min-node` never names — no field to cross.
    /// `forget_rolled_back_states` deletes `mls_state`, which the loop does
    /// mirror (live sessions with their persisted version), so it crosses by
    /// construction; it is refused unless the node is stopped, checked under
    /// the same `state` lock a start takes.
    const KNOWN_DIRECT_STORE_OPEN_SITES: usize = 36;

    /// The production text of the file WITHOUT this module — see `SELF_MARKER`.
    fn production_source() -> &'static str {
        match LIB_RS.find(SELF_MARKER) {
            Some(idx) => &LIB_RS[..idx],
            None => LIB_RS,
        }
    }

    /// Counts occurrences outside comment lines (`//...`/`///...`). Does not strip
    /// a comment that follows code on the same line — in the production part
    /// of the file no site has such an occurrence (otherwise the count would diverge from
    /// the pin and the test below would catch it).
    fn count_direct_open_calls(src: &str) -> usize {
        src.lines()
            .filter(|line| !line.trim_start().starts_with("//"))
            .map(|line| {
                line.matches("self.open_store(").count()
                    + line.matches("min_store::Store::open(").count()
            })
            .sum()
    }

    /// First the instrument, then the measurement: a parser that finds NOTHING (or
    /// counts comments) would make the pin below forever-green regardless of
    /// the real number of sites.
    #[test]
    fn the_parser_itself_finds_what_is_there_and_nothing_where_there_is_none() {
        let call_a = ["self.open_store", "(&id)?;"].concat();
        let call_b = ["min_store::Store::open", "(&p, dek)?;"].concat();
        assert_eq!(count_direct_open_calls(&format!("let s = {call_a}")), 1);
        assert_eq!(count_direct_open_calls(&format!("let s = {call_b}")), 1);
        assert_eq!(
            count_direct_open_calls(&format!(
                "        let s = {call_a} // two calls\n        let t = {call_b}"
            )),
            2
        );
        assert_eq!(
            count_direct_open_calls(&format!("/// mentions {call_a} in a doc comment")),
            0
        );
        assert_eq!(count_direct_open_calls(&format!("    // {call_b}")), 0);
        assert_eq!(count_direct_open_calls("let x = 1;"), 0);
    }

    #[test]
    fn self_marker_is_present_verbatim() {
        assert!(
            LIB_RS.contains(SELF_MARKER),
            "SELF_MARKER not found in the file — module renamed, production_source() no longer excludes itself from the count"
        );
    }

    #[test]
    fn direct_store_open_site_count_is_pinned() {
        let found = count_direct_open_calls(production_source());
        assert_eq!(
            found, KNOWN_DIRECT_STORE_OPEN_SITES,
            "number of direct Store opens in min-ffi/src/lib.rs changed (now {found}, was {KNOWN_DIRECT_STORE_OPEN_SITES}) — new or removed site: apply the same question that closed FFI-OPENS-STORE-BEHIND-NODE (whether it intersects the NodeLoopState field in the node.rs handler, not by the 'this is a write' criterion), and update this constant with justification, not silently"
        );
    }
}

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
mod roster_post_queue_overflow_tests {
    use super::*;

    /// An owner (`alice`) with a channel whose members are `bob`, then `carol`.
    struct ChannelStand {
        api: Arc<NodeApi>,
        dir: PathBuf,
        roster_id_hex: String,
        bob_dest_hex: String,
        carol_dest_hex: String,
    }

    impl Drop for ChannelStand {
        fn drop(&mut self) {
            std::fs::remove_dir_all(&self.dir).ok();
        }
    }

    async fn channel_with_two_members(tag: &str) -> ChannelStand {
        let dir = std::env::temp_dir().join(format!(
            "min-ffi-roster-overflow-{tag}-{}-{}",
            std::process::id(),
            rand::random::<u64>()
        ));
        std::fs::create_dir_all(&dir).expect("stand config dir");
        let api = NodeApi::new(dir.to_string_lossy().into_owned(), Some(vec![0x5Au8; 32]))
            .expect("NodeApi::new");
        for name in ["alice", "bob", "carol"] {
            api.identity_create(name.into(), false, false)
                .expect("identity_create");
        }
        let roster_id_hex = api
            .roster_create("alice".into(), "news".into(), FfiRosterPolicy::Group)
            .expect("roster_create")
            .roster_id_hex;
        let bob = api.identity_load("bob".into()).expect("load bob");
        let carol = api.identity_load("carol".into()).expect("load carol");
        api.roster_add_member(
            "alice".into(),
            roster_id_hex.clone(),
            bob.hybrid_identity_hex,
            FfiRosterRole::Member,
        )
        .expect("add bob");
        // Fan-out order is `added_at_ms ASC`; a tie would leave it to SQLite.
        tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        api.roster_add_member(
            "alice".into(),
            roster_id_hex.clone(),
            carol.hybrid_identity_hex,
            FfiRosterRole::Member,
        )
        .expect("add carol");
        ChannelStand {
            api,
            dir,
            roster_id_hex,
            bob_dest_hex: bob.destination_hash_hex,
            carol_dest_hex: carol.destination_hash_hex,
        }
    }

    /// Installs a running-node stand-in whose command queue already holds
    /// `prefill` commands. The receiver is handed back and must be kept: a
    /// dropped receiver turns `Full` into `Closed`.
    async fn stall_node_with_queue_holding(
        api: &NodeApi,
        prefill: usize,
    ) -> mpsc::Receiver<CoreCommand> {
        let (commands_tx, commands_rx) = mpsc::channel::<CoreCommand>(COMMANDS_BUFFER);
        for i in 0..prefill {
            commands_tx
                .try_send(CoreCommand::SyncPropagation)
                .unwrap_or_else(|e| panic!("prefill command {i} of {prefill} rejected: {e}"));
        }
        *api.state.lock().await = Some(RunState {
            cancel: CancellationToken::new(),
            join: tokio::spawn(std::future::pending::<Result<(), std::convert::Infallible>>()),
            commands_tx,
        });
        commands_rx
    }

    #[tokio::test]
    async fn a_post_that_overflows_the_command_queue_names_the_member_left_out() {
        let stand = channel_with_two_members("partial").await;
        let prefill = COMMANDS_BUFFER - 1;
        let _undrained = stall_node_with_queue_holding(&stand.api, prefill).await;

        let outcome = stand
            .api
            .roster_post("alice".into(), stand.roster_id_hex.clone(), "hello".into())
            .await
            .expect("one copy fits, so the post is a partial success, not an error");

        println!(
            "ARM partial prefill={prefill} send_ids={} skipped={:?} bob={} carol={}",
            outcome.send_ids.len(),
            outcome.skipped_members,
            stand.bob_dest_hex,
            stand.carol_dest_hex
        );
        assert_eq!(
            outcome.send_ids.len(),
            1,
            "the first copy (bob) takes the last free slot"
        );
        assert_eq!(
            outcome.skipped_members,
            vec![stand.carol_dest_hex.clone()],
            "the copy that met a full queue must be reported by its member's LXMF address"
        );
    }

    #[tokio::test]
    async fn a_post_that_enqueues_no_copy_at_all_is_a_transport_error() {
        let stand = channel_with_two_members("all-full").await;
        let prefill = COMMANDS_BUFFER;
        let _undrained = stall_node_with_queue_holding(&stand.api, prefill).await;

        let result = stand
            .api
            .roster_post("alice".into(), stand.roster_id_hex.clone(), "hello".into())
            .await;

        println!("ARM all-full prefill={prefill} result={result:?}");
        match result {
            Err(FfiError::Transport(msg)) => assert!(
                msg.contains("command buffer full"),
                "the error must name the full queue: {msg}"
            ),
            other => {
                panic!("no copy was enqueued, so the caller must get Err(Transport), got {other:?}")
            }
        }
    }
}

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
mod start_drop_orphan_tests {
    use super::*;
    use std::time::{Duration, Instant};

    const LISTEN_ADDR: &str = "127.0.0.1:0";
    /// How long a dropped start may take to leave no loop behind.
    const ORPHAN_WINDOW: Duration = Duration::from_millis(500);
    /// Lets a started loop spawn what it spawns before a reading.
    const SETTLE: Duration = Duration::from_millis(300);
    const POLL: Duration = Duration::from_millis(10);
    const START_LIMIT: Duration = Duration::from_secs(10);

    struct Stand {
        api: Arc<NodeApi>,
        dir: PathBuf,
    }

    impl Drop for Stand {
        fn drop(&mut self) {
            std::fs::remove_dir_all(&self.dir).ok();
        }
    }

    fn stand() -> Stand {
        let dir = std::env::temp_dir().join(format!(
            "min-ffi-start-drop-{}-{}",
            std::process::id(),
            rand::random::<u64>()
        ));
        std::fs::create_dir_all(&dir).expect("stand config dir");
        let api = NodeApi::new(dir.to_string_lossy().into_owned(), None).expect("NodeApi::new");
        api.identity_create("alice".into(), false, false)
            .expect("identity_create");
        Stand { api, dir }
    }

    /// The `NodeApi` itself plus one per live `NodeContext`.
    fn contexts(api: &NodeApi) -> usize {
        Arc::strong_count(&api.metrics)
    }

    /// Alive tasks on the runtime `node_loop` is spawned on.
    fn loop_tasks(api: &NodeApi) -> usize {
        api.runtime_handle()
            .expect("NodeApi runtime")
            .metrics()
            .num_alive_tasks()
    }

    fn start(api: &NodeApi) -> impl std::future::Future<Output = Result<String, FfiError>> + '_ {
        api.start_listen("alice".into(), LISTEN_ADDR.into(), "delivery".into())
    }

    /// Time until no context and no loop task is left, or `None` after `limit`.
    async fn wait_idle(api: &NodeApi, limit: Duration) -> Option<Duration> {
        let started = Instant::now();
        loop {
            if contexts(api) == 1 && loop_tasks(api) == 0 {
                return Some(started.elapsed());
            }
            if started.elapsed() >= limit {
                return None;
            }
            tokio::time::sleep(POLL).await;
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_dropped_start_leaves_no_node_loop_behind() {
        let stand = stand();
        let api = &*stand.api;
        assert_eq!(
            (contexts(api), loop_tasks(api)),
            (1, 0),
            "idle before any start"
        );

        // Control: one completed start, then stop.
        tokio::time::timeout(START_LIMIT, start(api))
            .await
            .expect("control start timed out")
            .expect("control start");
        tokio::time::sleep(SETTLE).await;
        let (control_contexts, control_tasks) = (contexts(api), loop_tasks(api));
        api.stop().await.expect("control stop");
        let control_idle = wait_idle(api, Duration::from_secs(2)).await;
        println!(
            "ARM control contexts={control_contexts} loop_tasks={control_tasks} \
             idle_after_stop={control_idle:?}"
        );
        assert!(
            control_contexts == 2 && control_tasks >= 1 && control_idle.is_some(),
            "instrument void: a live loop must read contexts == 2 and loop_tasks >= 1, \
             and a stopped one must read idle"
        );

        // (a) A start dropped while it waits on a receiver lock. The test holds
        // `events_rx` the way an in-flight `recv_event` does. Once the
        // `NodeContext` exists, the only await points left in `finalize_start`
        // are the receiver locks, so seeing it between polls puts the future
        // there.
        let held = api.events_rx.lock().await;
        let mut pending = Box::pin(start(api));
        let deadline = Instant::now() + START_LIMIT;
        while contexts(api) < 2 {
            tokio::select! {
                biased;
                result = &mut pending => {
                    panic!("start returned while events_rx was held: {result:?}")
                }
                () = tokio::time::sleep(POLL) => {}
            }
            assert!(
                Instant::now() < deadline,
                "the start never built its NodeContext"
            );
        }
        assert!(
            api.state.try_lock().is_err(),
            "the start must still hold the state guard when it is dropped"
        );
        let tasks_in_window = loop_tasks(api);
        drop(pending);
        drop(held);
        let state_is_none = api.state.lock().await.is_none();
        let idle_after_drop = wait_idle(api, ORPHAN_WINDOW).await;
        let (drop_contexts, drop_tasks) = (contexts(api), loop_tasks(api));
        // The receivers a dropped start may have published have no senders
        // left: reading them must look like an idle node, not hang or fail.
        let event_after_drop = tokio::time::timeout(Duration::from_secs(1), api.recv_event()).await;
        println!(
            "ARM a loop_tasks_in_window={tasks_in_window} state_is_none={state_is_none} \
             idle_after_drop={idle_after_drop:?} contexts={drop_contexts} loop_tasks={drop_tasks} \
             recv_event={event_after_drop:?}"
        );

        // (b) The next start after the drop.
        tokio::time::timeout(START_LIMIT, start(api))
            .await
            .expect("second start timed out")
            .expect("second start");
        tokio::time::sleep(SETTLE).await;
        let (second_contexts, second_tasks) = (contexts(api), loop_tasks(api));
        api.stop().await.expect("second stop");
        tokio::time::sleep(SETTLE).await;
        println!(
            "ARM b contexts={second_contexts} loop_tasks={second_tasks} \
             control_loop_tasks={control_tasks}; after stop contexts={} loop_tasks={}",
            contexts(api),
            loop_tasks(api)
        );

        assert!(
            state_is_none,
            "a dropped start must not leave RunState behind"
        );
        assert!(
            matches!(event_after_drop, Ok(Ok(None))),
            "recv_event after a dropped start must read as an idle node: {event_after_drop:?}"
        );
        assert!(
            idle_after_drop.is_some(),
            "a dropped start left a node_loop running: contexts={drop_contexts} \
             loop_tasks={drop_tasks} after {ORPHAN_WINDOW:?}"
        );
        assert!(
            second_contexts == 2 && second_tasks <= control_tasks,
            "the start after a dropped one must leave exactly one live loop: \
             contexts={second_contexts} (one loop reads 2), loop_tasks={second_tasks} \
             (one loop read {control_tasks})"
        );
    }

    /// `TCP-ACCEPT-LOOP-OUTLIVES-STOP`: `stop()` must release the listening
    /// port, so the next start on the same address binds. No connection comes
    /// in: the accept loop used to learn that its server was gone only from
    /// the next inbound connection. The first start returning the bound
    /// address is the control that the port was taken at all.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_stopped_listener_restarts_on_the_same_port() {
        const RESTARTS: usize = 5;
        let stand = stand();
        let api = &*stand.api;
        let addr = tokio::time::timeout(START_LIMIT, start(api))
            .await
            .expect("first start timed out")
            .expect("first start");
        for cycle in 1..=RESTARTS {
            api.stop().await.expect("stop");
            let restarted = tokio::time::timeout(
                START_LIMIT,
                api.start_listen("alice".into(), addr.clone(), "delivery".into()),
            )
            .await
            .expect("restart timed out");
            println!("ARM restart cycle={cycle} addr={addr} result={restarted:?}");
            if let Err(e) = restarted {
                panic!("restart {cycle} on {addr} after stop() failed: {e:?}");
            }
        }
        api.stop().await.expect("final stop");
    }

    // `FFI-START-EARLY-AWAIT-ORPHANS`: a start dropped at an await BEFORE
    // `finalize_start` (`prepare_node`, `serve`, `connect_persistent`), or at
    // one of its locks once the transport exists, must not leave transport
    // tasks behind either. `serve` and `connect_persistent` spawn those tasks
    // on the caller's runtime, not on the `NodeApi` one, so these arms bring
    // their own caller runtime and read its alive-task count next to the two
    // counters above, plus the listening port or the peer's socket.

    use std::future::Future;
    use std::net::SocketAddr;
    use std::task::Poll;
    use tokio::io::AsyncReadExt;

    /// How long a start must stay pending to count as stalled at an await.
    const STALL: Duration = Duration::from_millis(200);
    const SENTINEL: &str = "sentinel: prepare_node has not returned";

    /// The caller's runtime. Its single blocking thread runs blocking jobs in
    /// FIFO order, which lets a [`Blocker`] hold a start at a chosen
    /// `spawn_blocking` await.
    fn caller_runtime() -> tokio::runtime::Runtime {
        tokio::runtime::Builder::new_current_thread()
            .max_blocking_threads(1)
            .enable_all()
            .build()
            .expect("caller runtime")
    }

    /// Alive tasks on the caller's runtime: `serve`'s accept loop and a TCP
    /// client's handler live there. Blocking jobs are not counted.
    fn transport_tasks() -> usize {
        tokio::runtime::Handle::current()
            .metrics()
            .num_alive_tasks()
    }

    fn free_port() -> u16 {
        std::net::TcpListener::bind("127.0.0.1:0")
            .and_then(|probe| probe.local_addr())
            .expect("free port")
            .port()
    }

    /// `true` while a listener holds any of `addrs`: our own bind fails with
    /// `AddrInUse`.
    fn bound(addrs: &[SocketAddr]) -> bool {
        addrs
            .iter()
            .any(|addr| match std::net::TcpListener::bind(addr) {
                Ok(_probe) => false,
                Err(e) if e.kind() == std::io::ErrorKind::AddrInUse => true,
                Err(e) => panic!("the port probe on {addr} failed for another reason: {e}"),
            })
    }

    /// Sockets of this process whose SYN to `127.0.0.1:port` is still
    /// unanswered (`/proc/net/tcp` state `02`, SYN_SENT). The table is the
    /// whole machine's: matched on the port alone, a socket of another test or
    /// session dialling the same port number on any host read as a second SYN
    /// here (TASK-228), so the remote address and the socket inode must both
    /// be ours.
    fn syn_sent_to(port: u16) -> usize {
        let own = own_socket_inodes();
        let table = std::fs::read_to_string("/proc/net/tcp").expect("/proc/net/tcp");
        // `/proc/net/tcp` prints the IPv4 address as a little-endian word.
        let remote = format!("0100007F:{port:04X}");
        table
            .lines()
            .skip(1)
            .filter(|line| {
                let cols: Vec<&str> = line.split_whitespace().collect();
                cols.len() > 9 && cols[2] == remote && cols[3] == "02" && own.contains(cols[9])
            })
            .count()
    }

    /// Inodes of the sockets this process holds open.
    fn own_socket_inodes() -> std::collections::HashSet<String> {
        std::fs::read_dir("/proc/self/fd")
            .expect("/proc/self/fd")
            .filter_map(|fd| std::fs::read_link(fd.ok()?.path()).ok())
            .filter_map(|target| {
                let inode = target
                    .to_str()?
                    .strip_prefix("socket:[")?
                    .strip_suffix(']')?;
                Some(inode.to_owned())
            })
            .collect()
    }

    /// `prepare_node` overwrites the config fallback when it returns into the
    /// start (with `None`: the stand has no `config.toml`), so a planted
    /// sentinel tells whether it has returned.
    fn plant_sentinel(api: &NodeApi) {
        *api.config_fallback.lock().expect("config_fallback") = Some(ConfigFallback {
            kind: SENTINEL.into(),
            detail: String::new(),
            path: String::new(),
        });
    }

    #[derive(Debug)]
    struct Reading {
        state_held: bool,
        prepared: bool,
        contexts: usize,
        loop_tasks: usize,
        transport_tasks: usize,
        bound: bool,
    }

    fn reading(api: &NodeApi, addrs: &[SocketAddr]) -> Reading {
        Reading {
            state_held: api.state.try_lock().is_err(),
            prepared: api.config_fallback().is_none_or(|f| f.kind != SENTINEL),
            contexts: contexts(api),
            loop_tasks: loop_tasks(api),
            transport_tasks: transport_tasks(),
            bound: bound(addrs),
        }
    }

    /// Time until nothing of a start is left: no context, no loop, no
    /// transport task, none of `addrs` bound. `None` after `limit`.
    async fn wait_clean(api: &NodeApi, addrs: &[SocketAddr], limit: Duration) -> Option<Duration> {
        let started = Instant::now();
        loop {
            if contexts(api) == 1 && loop_tasks(api) == 0 && transport_tasks() == 0 && !bound(addrs)
            {
                return Some(started.elapsed());
            }
            if started.elapsed() >= limit {
                return None;
            }
            tokio::time::sleep(POLL).await;
        }
    }

    /// Poll `pending` until `reached()` holds; it must not complete first.
    async fn drive_until<F>(pending: &mut F, what: &str, mut reached: impl FnMut() -> bool)
    where
        F: Future + Unpin,
        F::Output: std::fmt::Debug,
    {
        let deadline = Instant::now() + START_LIMIT;
        while !reached() {
            tokio::select! {
                biased;
                result = &mut *pending => panic!("the start returned before {what}: {result:?}"),
                () = tokio::time::sleep(POLL) => {}
            }
            assert!(Instant::now() < deadline, "the start never reached {what}");
        }
    }

    async fn poll_once<F: Future + Unpin>(pending: &mut F) -> Poll<F::Output> {
        std::future::poll_fn(|cx| Poll::Ready(std::pin::Pin::new(&mut *pending).poll(cx))).await
    }

    /// A completed start on `addr` after the dropped one, stopped again.
    async fn restart_listen(api: &NodeApi, addr: SocketAddr) -> Result<String, FfiError> {
        let restarted = tokio::time::timeout(
            START_LIMIT,
            api.start_listen("alice".into(), addr.to_string(), "delivery".into()),
        )
        .await
        .expect("restart timed out");
        if restarted.is_ok() {
            api.stop().await.expect("stop after restart");
        }
        restarted
    }

    /// Holds the caller runtime's only blocking thread until released.
    struct Blocker {
        started: tokio::sync::oneshot::Receiver<()>,
        release: std::sync::mpsc::Sender<()>,
        done: tokio::task::JoinHandle<()>,
    }

    impl Blocker {
        /// Queued behind every blocking job queued so far.
        fn queued() -> Self {
            let (started_tx, started) = tokio::sync::oneshot::channel();
            let (release, release_rx) = std::sync::mpsc::channel::<()>();
            let done = tokio::task::spawn_blocking(move || {
                let _ = started_tx.send(());
                let _ = release_rx.recv();
            });
            Self {
                started,
                release,
                done,
            }
        }

        /// Once it runs, every job queued before it has finished and every
        /// job queued after it waits.
        async fn wait_started(mut self) -> Self {
            (&mut self.started).await.expect("blocker started");
            self
        }

        async fn holding() -> Self {
            Self::queued().wait_started().await
        }

        async fn release(self) {
            let Self { release, done, .. } = self;
            drop(release);
            done.await.expect("blocker");
        }
    }

    /// Returns once every blocking job queued so far has run.
    async fn drain_blocking() {
        Blocker::holding().await.release().await;
    }

    /// Dropped at `prepare_node`: its job is queued behind a blocker, so the
    /// start holds the state guard and waits there. Nothing of the transport
    /// exists yet; the queued job still runs after the drop.
    #[test]
    fn a_start_dropped_at_prepare_node_leaves_no_transport() {
        caller_runtime().block_on(async {
            let stand = stand();
            let api = &*stand.api;
            let addr = SocketAddr::from(([127, 0, 0, 1], free_port()));
            plant_sentinel(api);
            let held = Blocker::holding().await;
            let mut pending =
                Box::pin(api.start_listen("alice".into(), addr.to_string(), "delivery".into()));
            let stalled = tokio::time::timeout(STALL, &mut pending).await.is_err();
            let at = reading(api, &[addr]);
            assert!(
                stalled
                    && at.state_held
                    && !at.prepared
                    && at.contexts == 1
                    && at.loop_tasks == 0
                    && !at.bound,
                "the start is not held at prepare_node: stalled={stalled} {at:?}"
            );

            drop(pending);
            held.release().await;
            drain_blocking().await;
            let clean = wait_clean(api, &[addr], ORPHAN_WINDOW).await;
            let after = reading(api, &[addr]);
            let restart = restart_listen(api, addr).await;
            println!(
                "ARM prepare_node at={at:?} clean_after={clean:?} after={after:?} \
                 restart={restart:?}"
            );
            assert!(
                clean.is_some(),
                "a start dropped at prepare_node left something behind: {after:?}"
            );
            assert!(
                restart.is_ok(),
                "the next start on {addr} failed: {restart:?}"
            );
        });
    }

    /// Dropped at `serve`: the address is a name, so `serve` resolves it on
    /// the blocking pool, and that lookup is queued behind a blocker that
    /// itself ran only after `prepare_node`'s job.
    #[test]
    fn a_start_dropped_at_serve_leaves_no_listener() {
        caller_runtime().block_on(async {
            let stand = stand();
            let api = &*stand.api;
            let port = free_port();
            let name = format!("localhost:{port}");
            let addrs: Vec<SocketAddr> = std::net::ToSocketAddrs::to_socket_addrs(&name)
                .expect("resolve localhost")
                .collect();
            plant_sentinel(api);
            let first = Blocker::holding().await;
            let mut pending =
                Box::pin(api.start_listen("alice".into(), name.clone(), "delivery".into()));
            // One poll: past the state lock, `prepare_node`'s job queued
            // behind `first`.
            assert!(
                poll_once(&mut pending).await.is_pending(),
                "the start returned while the blocking thread was held"
            );
            let second = Blocker::queued();
            first.release().await;
            // `second` runs after `prepare_node`'s job and holds the thread
            // for `serve`'s lookup.
            let second = second.wait_started().await;
            let stalled = tokio::time::timeout(STALL, &mut pending).await.is_err();
            let at = reading(api, &addrs);
            assert!(
                stalled
                    && at.state_held
                    && at.prepared
                    && at.contexts == 1
                    && at.loop_tasks == 0
                    && !at.bound,
                "the start is not held at serve: stalled={stalled} {at:?}"
            );

            drop(pending);
            second.release().await;
            drain_blocking().await;
            let clean = wait_clean(api, &addrs, ORPHAN_WINDOW).await;
            let after = reading(api, &addrs);
            let restart = restart_listen(api, SocketAddr::from(([127, 0, 0, 1], port))).await;
            println!(
                "ARM serve addrs={addrs:?} at={at:?} clean_after={clean:?} after={after:?} \
                 restart={restart:?}"
            );
            assert!(
                clean.is_some(),
                "a start dropped at serve left something behind: {after:?}"
            );
            assert!(
                restart.is_ok(),
                "the next start on {name} failed: {restart:?}"
            );
        });
    }

    /// Dropped at `connect_persistent`: the peer listens with backlog 0 and a
    /// filler connection it never accepts, so the kernel drops our SYN and the
    /// connect waits with a socket in SYN_SENT.
    #[test]
    fn a_start_dropped_at_connect_leaves_no_client_task() {
        caller_runtime().block_on(async {
            let stand = stand();
            let api = &*stand.api;
            let socket = tokio::net::TcpSocket::new_v4().expect("peer socket");
            socket
                .bind(SocketAddr::from(([127, 0, 0, 1], 0)))
                .expect("peer bind");
            let peer = socket.listen(0).expect("peer listen");
            let peer_addr = peer.local_addr().expect("peer addr");
            let _filler = std::net::TcpStream::connect(peer_addr).expect("filler connect");
            plant_sentinel(api);
            let mut pending = Box::pin(api.start_client(
                "alice".into(),
                peer_addr.to_string(),
                "delivery".into(),
            ));
            drive_until(&mut pending, "a SYN to the peer", || {
                syn_sent_to(peer_addr.port()) > 0
            })
            .await;
            let stalled = tokio::time::timeout(STALL, &mut pending).await.is_err();
            let at = reading(api, &[]);
            let syn_at = syn_sent_to(peer_addr.port());
            assert!(
                stalled
                    && at.state_held
                    && at.prepared
                    && at.contexts == 1
                    && at.loop_tasks == 0
                    && syn_at == 1,
                "the start is not held at connect_persistent: stalled={stalled} \
                 syn_sent={syn_at} {at:?}"
            );

            drop(pending);
            let clean = wait_clean(api, &[], ORPHAN_WINDOW).await;
            let syn_after = syn_sent_to(peer_addr.port());
            let after = reading(api, &[]);
            println!(
                "ARM connect at={at:?} syn_sent_at={syn_at} clean_after={clean:?} \
                 syn_sent_after={syn_after} after={after:?}"
            );
            assert!(
                clean.is_some() && syn_after == 0,
                "a start dropped at connect_persistent left something behind: \
                 syn_sent={syn_after} {after:?}"
            );
        });
    }

    /// Dropped at a receiver lock in `finalize_start`, after `serve` bound
    /// the port: the `ServerHandle` goes with the future, and the accept loop
    /// `serve` spawned must go with it.
    #[test]
    fn a_start_dropped_after_serve_leaves_no_listener() {
        caller_runtime().block_on(async {
            let stand = stand();
            let api = &*stand.api;
            let addr = SocketAddr::from(([127, 0, 0, 1], free_port()));
            let held = api.events_rx.lock().await;
            let mut pending =
                Box::pin(api.start_listen("alice".into(), addr.to_string(), "delivery".into()));
            drive_until(&mut pending, "its NodeContext", || contexts(api) == 2).await;
            let at = reading(api, &[addr]);
            assert!(
                at.state_held
                    && at.contexts == 2
                    && at.loop_tasks == 0
                    && at.bound
                    && at.transport_tasks == 1,
                "instrument void or not at the lock: a start past serve must hold the \
                 state guard, one NodeContext, the port and one accept task: {at:?}"
            );

            drop(pending);
            drop(held);
            let clean = wait_clean(api, &[addr], ORPHAN_WINDOW).await;
            let after = reading(api, &[addr]);
            let restart = restart_listen(api, addr).await;
            println!(
                "ARM after_serve at={at:?} clean_after={clean:?} after={after:?} \
                 restart={restart:?}"
            );
            assert!(
                clean.is_some(),
                "a start dropped after serve left its listener behind: {after:?}"
            );
            assert!(
                restart.is_ok(),
                "the next start on {addr} failed: {restart:?}"
            );
        });
    }

    /// Dropped at a receiver lock in `finalize_start`, after
    /// `connect_persistent` connected: the client's handler must end and
    /// close the connection, which the peer reads as EOF.
    #[test]
    fn a_start_dropped_after_connect_leaves_no_client_task() {
        caller_runtime().block_on(async {
            let stand = stand();
            let api = &*stand.api;
            let peer = tokio::net::TcpListener::bind("127.0.0.1:0")
                .await
                .expect("peer bind");
            let peer_addr = peer.local_addr().expect("peer addr");
            let held = api.events_rx.lock().await;
            let mut pending = Box::pin(api.start_client(
                "alice".into(),
                peer_addr.to_string(),
                "delivery".into(),
            ));
            drive_until(&mut pending, "its NodeContext", || contexts(api) == 2).await;
            let (mut peer_side, _) = tokio::time::timeout(START_LIMIT, peer.accept())
                .await
                .expect("peer accept timed out")
                .expect("peer accept");
            let at = reading(api, &[]);
            // Control: while the handler lives, the silent connection stays open.
            let mut byte = [0u8; 1];
            let live_read = tokio::time::timeout(STALL, peer_side.read(&mut byte)).await;
            assert!(
                at.state_held
                    && at.contexts == 2
                    && at.loop_tasks == 0
                    && at.transport_tasks == 1
                    && live_read.is_err(),
                "instrument void or not at the lock: {at:?} live_read={live_read:?}"
            );

            drop(pending);
            drop(held);
            let read = tokio::time::timeout(ORPHAN_WINDOW, peer_side.read(&mut byte)).await;
            let clean = wait_clean(api, &[], ORPHAN_WINDOW).await;
            let after = reading(api, &[]);
            println!(
                "ARM after_connect at={at:?} peer_read={read:?} clean_after={clean:?} \
                 after={after:?}"
            );
            assert!(
                matches!(read, Ok(Ok(0))) && clean.is_some(),
                "a start dropped after connect_persistent left its client behind: \
                 peer_read={read:?} {after:?}"
            );
        });
    }
}
