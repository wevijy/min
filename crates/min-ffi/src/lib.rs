// SPDX-License-Identifier: Apache-2.0
//! `min-ffi` — UniFFI bindings для `min-node`.
//!
//! Phase 1: identity API (sync).
//! Phase 2: async lifecycle (`start_listen` + `stop` + `recv_event`).
//!
//! ## Контракт `config_dir`
//!
//! `config_dir` — **уже app-scoped** путь, переданный caller'ом:
//! - Android: `Context.filesDir.absolutePath` (= `/data/data/<pkg>/files/`).
//! - CLI/desktop: например `~/.config/min`.
//!
//! `min-ffi` НЕ добавляет суффикс `min/` сам. Раскладка файлов:
//! `<config_dir>/<name>.identity` для приватного ключа,
//! `<config_dir>/<name>/messages.db` для SQLite store.
//!
//! ## Runtime
//!
//! Tokio Runtime создаётся в sync `new()` и хранится в `Option`. На `Drop`
//! используется `shutdown_background()` — без этого drop NodeApi из tokio
//! context (например, из Kotlin coroutine) приводит к панике
//! `Cannot drop a runtime in a context where blocking is not allowed`.

use min_identity::ADDRESS_LEN;
use std::path::PathBuf;
use std::sync::Arc;

/// WIDTH-DRIFT S2: ширина протокольного адреса в байтах — единственный экспорт
/// этого числа через FFI-границу.
///
/// `identity_hash` / `destination_hash` / `transport_id` / BLE `peer_id` имеют
/// ровно такую ширину; hex-представление вдвое длиннее. Kotlin обязан брать
/// значение отсюда, а не держать свой литерал: до WIDTH-DRIFT пять Kotlin-
/// сайтов застряли на 16 байтах после расширения адреса до 24 (`A1b`), и
/// заметить это было негде — компилятор за границу не смотрит.
///
/// Единый источник — [`min_identity::ADDRESS_LEN`].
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
/// IDEXPORT base-2: sealed-entropy файл (отдельный at-rest-домен) рядом
/// с identity-файлом — позволяет повторно показать backup-мнемонику.
const SEED_EXT: &str = "seed";
/// SEC-13: per-install salt-файл `.identity_salt` в `config_dir`.
/// Имена identity-файлов = `hex(sha256(salt||name)[..8]).identity` — `ls`
/// каталога не раскрывает human-name. Salt не секрет (защищает только от
/// rainbow-table без install-time access); живёт рядом с identity, на
/// первом доступе создаётся атомарно. Pre-existing `{name}.identity` /
/// `{name}.seed` мигрируются на первый load (rename → новое hash-имя).
const IDENTITY_NAME_SALT_FILE: &str = ".identity_salt";
const IDENTITY_NAME_SALT_LEN: usize = 16;
const IDENTITY_NAME_HASH_BYTES: usize = 8;
const MNEMONIC_AT_REST_DOMAIN: &[u8] = b"min-identity-mnemonic-at-rest-v1";
/// SEC-1 HKDF domain-separation для identity-key envelope. Tier-2
/// messages.db возьмёт другую строку → тот же device-DEK изолированно.
const ID_AT_REST_DOMAIN: &[u8] = b"min-identity-at-rest-v1";
/// Places bound into the at-rest AAD, so the identity key and the mnemonic
/// entropy cannot stand in for each other even under one domain mix-up.
const ID_AT_REST_PLACE: &[u8] = b"identity.private";
const MNEMONIC_AT_REST_PLACE: &[u8] = b"identity.entropy";
const LXMF_ASPECTS: &[&str] = &[DELIVERY_ASPECT];
/// Канал событий. При полном буфере `try_send` дропает event и пишет warn.
const EVENTS_BUFFER: usize = 256;
/// Канал команд FFI → node_loop. `send_lxmf` использует `try_send` —
/// при переполнении возвращает `FfiError::Transport`, caller дольжен retry.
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

/// SEC-13: считать (или создать на лету при first-install) per-install
/// salt из `<config_dir>/.identity_salt`. Salt не секрет — защищает только
/// от rainbow-table при доступе к каталогу без install-time access.
fn name_salt(config_dir: &std::path::Path) -> Result<[u8; IDENTITY_NAME_SALT_LEN], FfiError> {
    let salt_path = config_dir.join(IDENTITY_NAME_SALT_FILE);
    if let Ok(buf) = std::fs::read(&salt_path) {
        if let Ok(arr) = <[u8; IDENTITY_NAME_SALT_LEN]>::try_from(buf.as_slice()) {
            return Ok(arr);
        }
        // Битый/неверный размер — перегенерим (read-only fallback всё равно
        // ничего полезного не даст: legacy fallback миграции тут не нужен,
        // т.к. файл-маркер сам генерим мы).
    }
    use rand::Rng;
    let mut buf = [0u8; IDENTITY_NAME_SALT_LEN];
    rand::rand_core::UnwrapErr(rand::rngs::SysRng).fill_bytes(&mut buf);
    NodeApi::atomic_write_0600(&salt_path, &buf)?;
    Ok(buf)
}

/// SEC-13: 16-hex-char стем = `hex(sha256(salt || name)[..8])`. 8 байт
/// = 64 бит уникальности достаточно для каталога с few-of-identities
/// (collision-resistance birthday ≈ 2³² — на устройство неактуально).
fn hashed_stem(salt: &[u8], name: &str) -> String {
    let mut h = Sha256::new();
    h.update(salt);
    h.update(name.as_bytes());
    let d = h.finalize();
    hex::encode(&d[..IDENTITY_NAME_HASH_BYTES])
}

/// SEC-13: путь identity-файла под hashed-стем (после миграции legacy).
fn identity_file_path(config_dir: &std::path::Path, name: &str) -> Result<PathBuf, FfiError> {
    validate_identity_name(name)?;
    let salt = name_salt(config_dir)?;
    Ok(config_dir.join(format!("{}.{}", hashed_stem(&salt, name), IDENTITY_EXT)))
}

/// SEC-13: путь sealed-entropy файла (SEED_EXT) под hashed-стем.
fn seed_file_path(config_dir: &std::path::Path, name: &str) -> Result<PathBuf, FfiError> {
    validate_identity_name(name)?;
    let salt = name_salt(config_dir)?;
    Ok(config_dir.join(format!("{}.{}", hashed_stem(&salt, name), SEED_EXT)))
}

/// SEC-13: одноразовая миграция `{name}.identity`/`{name}.seed` → hashed.
/// Атомарный rename (одна ФС → одна inode); если нового файла нет и
/// legacy есть — переименовать. Безопасно при отсутствии legacy.
///
/// `FFI-SEC13-NAME-LEAKS-TO-LOG`: в логе печатается ТОЛЬКО hashed-стем.
/// Прежнее поле `from = %legacy_id.display()` несло `{name}.{ext}`, то есть
/// возвращало в logcat ровно то человекочитаемое имя, ради убирания которого
/// SEC-13 и делался. Тот же класс уже осознан в `min-node` («app_data несёт
/// display-name (PII) — логируем только длину»).
fn migrate_legacy_pair_if_needed(config_dir: &std::path::Path, name: &str) -> Result<(), FfiError> {
    let io = |e: std::io::Error| FfiError::Io(e.to_string());
    let new_id = identity_file_path(config_dir, name)?;
    let new_seed = seed_file_path(config_dir, name)?;
    let legacy_id = config_dir.join(format!("{name}.{IDENTITY_EXT}"));
    let legacy_seed = config_dir.join(format!("{name}.{SEED_EXT}"));
    // Стем один на пару файлов и уже не содержит имени; берём его из
    // готового пути, чтобы не читать salt-файл ещё раз.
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
    /// Pathfinder исчерпал попытки — путь к destination не разрешён.
    /// Эта ошибка **не возвращается** из `send_lxmf` (он queued-возврат),
    /// а используется как маркер reason'а в `SendStatus::Failed`.
    /// Документирована для Kotlin-стороны: matching `reason == "NoPath"`
    /// или `status_kind == Failed && reason.startsWith("NoPath")`.
    #[error("no path to destination")]
    NoPath,
    /// SEC-9 `FFI-DEK-NONE-CONFLATES-LOCKED-AND-ABSENT`: `lock_dek()`
    /// стёр device-DEK, а операция требует sealed-доступа к `messages.db`.
    /// Отличается от «DEK не задан вовсе» (legacy plaintext), где вызов
    /// проходит. Kotlin-сторона трактует это как «нужен re-unlock».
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
        // Неверный DEK/домен/порча/версия — целостность ключа нарушена.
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
            // Неверный пароль / порча — единственный «нормальный» отказ
            // re-auth. Kotlin-сторона трактует ЛЮБОЙ err `recovery_unwrap_
            // dek` как «не тот пароль» (gate + throttle, S4).
            R::WrongPassword => FfiError::InvalidArgument("wrong recovery password".into()),
            R::NotRecovery | R::UnsupportedVersion(_) => FfiError::InvalidArgument(err.to_string()),
            R::Kdf(m) => FfiError::Identity(format!("argon2: {m}")),
        }
    }
}

/// IDEXPORT #1 — запечатать device-DEK под recovery-паролём (S4 logout-flow:
/// Kotlin держит сырой DEK из Keystore → blob в `min_prefs`). Свободная
/// FFI-функция (чистая крипта, без `NodeApi`-стейта).
#[uniffi::export]
pub fn recovery_wrap_dek(dek: Vec<u8>, password: String) -> Result<Vec<u8>, FfiError> {
    // SEC-4-cleanup #2: обнуляем входной DEK-буфер при drop (Vec heap
    // переживёт scope иначе — security-critical для plaintext DEK на FFI-границе).
    let dek = Zeroizing::new(dek);
    let key = <[u8; 32]>::try_from(dek.as_slice())
        .map_err(|_| FfiError::InvalidArgument("DEK must be exactly 32 bytes".into()))?;
    let key = Zeroizing::new(key);
    recovery::wrap(&key, &password).map_err(FfiError::from)
}

/// IDEXPORT #1 — распечатать recovery-blob паролём → DEK (S4 re-auth:
/// Kotlin затем re-wrap'ит DEK обратно под Keystore, КРИТ-инвариант B2).
/// Любая ошибка = «неверный пароль» для gate'а.
#[uniffi::export]
pub fn recovery_unwrap_dek(blob: Vec<u8>, password: String) -> Result<Vec<u8>, FfiError> {
    recovery::unwrap(&blob, &password)
        .map(|k| k.to_vec())
        .map_err(FfiError::from)
}

// ──────────────────────────────────────────────────────────────────────
// IDEXPORT #3 — зашифрованный AND-gate backup (passphrase И мнемоника)
// ──────────────────────────────────────────────────────────────────────

impl From<backup::BackupError> for FfiError {
    fn from(err: backup::BackupError) -> Self {
        use backup::BackupError as B;
        match err {
            // AND-gate: который из двух неверен — blob не знает (одно
            // плечо, один HMAC), и UI обязан сказать «пароль ИЛИ слова».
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

/// Версия РАСКЛАДКИ inner-bundle. Внешний конверт `MNB1`
/// ([`min_crypto::backup`]) версионирует крипто-параметры независимо.
/// Bundle хранит ТОЛЬКО entropy (не сырые ключи) ⇒ identity на restore
/// ре-деривируется `min_identity::mnemonic::derive_seeds` — смена
/// деривации ОБЯЗАНА бампнуть эти байты (формат ↔ алгоритм связаны).
///
/// **V1** (legacy, 128-бит entropy): `ver(1) || entropy(16) || dek(32)
/// || name_len(u16 BE) || name || db` — байт-идентичен pre-SEC-17 для
/// 12-слов identity (regression-safe).
///
/// **V2** (SEC-17 high-security, переменная entropy): `ver(2) ||
/// entropy_len(u8) || entropy(N) || dek(32) || name_len(u16 BE) || name
/// || db`. `entropy_len` валидируется на decode (16/32 разрешены).
const BACKUP_BUNDLE_VER_V1: u8 = 1;
const BACKUP_BUNDLE_VER_V2: u8 = 2;
/// Пол политики backup-пароля (см. `ensure_strong_backup_passphrase`).
/// Зеркалится Kotlin'ом (`BackupPasswordPolicy`) — defense-in-depth.
const BACKUP_PASS_MIN_LEN: usize = 12;
const BACKUP_PASS_MIN_CLASSES: usize = 2;
/// Длина, с которой требование разнообразия снимается: фраза из слов
/// набирается одними строчными и правилу классов не удовлетворяет, хотя
/// стойка. Число из замера — см. `ensure_strong_backup_passphrase`.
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
    "gfhjkm",
    "ghbdtn",
    "пароль",
    "йцукен",
    "йцукенгшщзхъ",
    "фывапролджэ",
    "привет",
    "любовь",
    "солнышко",
];
/// Кап имени identity в bundle (anti-DoS на decode: HMAC уже валиден,
/// но дешёвая страховка от сюрприза-аллокации на битом-но-валидном blob).
const BACKUP_NAME_MAX: usize = 256;
/// V1 header: `ver(1) || entropy(16) || dek(32) || name_len(u16)` = 51.
const BACKUP_BUNDLE_HEAD_V1: usize = 1 + mnemonic::ENTROPY_LEN + 32 + 2;
/// V2 header MIN (без entropy байт): `ver(1) || entropy_len(1) || dek(32)
/// || name_len(u16)` = 36; полный = 36 + entropy_len.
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
                "узел не подтверждён: dest_hash {} из ссылки не ответил за \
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

/// Результат phase-1 ([`backup_import_parse`]) — расшифрованное
/// содержимое ДО записи на диск. Несёт чувствительные `dek`/`entropy`
/// (неизбежно для two-phase: устраняет brick-окно между записью файлов
/// и сохранением DEK в Keystore — Kotlin кладёт `dek` в Keystore МЕЖДУ
/// parse и apply).
#[derive(Debug, uniffi::Record)]
pub struct BackupContent {
    /// M2: UI показывает dest_hash и ждёт подтверждения до apply.
    pub identity: IdentityInfo,
    pub name: String,
    /// Device-DEK из backup. Kotlin ОБЯЗАН записать его в Keystore как
    /// device-DEK ПЕРЕД [`backup_import_apply`] — иначе messages.db
    /// нечитаем (brick, тот же класс что #1 re-wrap-инвариант).
    pub dek: Vec<u8>,
    /// 16B BIP39-entropy: `.seed` + ре-деривация identity на apply.
    pub entropy: Vec<u8>,
    /// messages.db verbatim (пусто = store ещё не создавался).
    pub db: Vec<u8>,
}

fn validate_identity_name(name: &str) -> Result<(), FfiError> {
    // SEC: "."/".." — path-traversal (config_dir/../x) мимо фильтра сепараторов.
    if name.is_empty() || name.contains('/') || name.contains('\\') || name == "." || name == ".." {
        return Err(FfiError::InvalidArgument(format!(
            "identity name must be non-empty and not contain path separators: {name:?}"
        )));
    }
    Ok(())
}

/// Политика backup-пароля. Порог выбран **замером**, а не на глаз.
///
/// В AND-gate (V2) сценарий, ради которого сменён формат, — «файл утёк И
/// мнемоника известна». В нём вся стойкость держится ровно на пароле:
/// атакующий платит один Argon2id (`m=19456, t=2, p=1`) за догадку.
/// Замер на десктопе — **87 догадок/с на ядро**; отсюда время перебора
/// ПОЛА политики (самого слабого пароля, который она пропустит):
///
/// | пол политики | 1 ядро | ферма 10^4 ядер |
/// |---|---|---|
/// | ≥10 симв., ≥2 класса | 697 368 лет | 70 лет |
/// | **≥12 симв., ≥2 класса (взято)** | 10^9 лет | **90 379 лет** |
/// | ≥14 симв., ≥3 класса (было) | 10^15 лет | 10^11 лет |
///
/// Взято **≥12 символов + ≥2 из 4 классов** — из двух порогов, названных
/// автором 2026-08-18 («можно 12 или 14»), меньший: цель ослабления —
/// запоминаемость.
///
/// **Пол политики — не главный риск, и замер это показал.** То, что люди
/// вводят на самом деле, стоит куда меньше собственной длины:
///
/// | что вводят | вариантов | ферма 10^4 ядер |
/// |---|---|---|
/// | «Пароль123!» — слово + суффикс | 10^9 | **10 минут** |
/// | 3 слова из словаря 10k | 10^12 | 7 дней |
/// | 4 слова из словаря 10k | 10^16 | 191 год |
///
/// «Пароль123!» — 11 символов и 3 класса, то есть счётчик классов его
/// пропускал бы и при прежней политике. Значит правило разнообразия не
/// защищает, а подталкивает ровно к такой форме. Поэтому подсказка в UI
/// зовёт набирать СЛОВА.
///
/// И поэтому же требование классов **снимается с длины 20**: фраза из
/// четырёх слов набирается одними строчными («horsebatterystapleclip»),
/// правилу не удовлетворяет и была бы отвергнута — а стоит 191 год против
/// 10 минут у пароля, который правило пропускает. Порог 20 взят из той же
/// таблицы: он отсекает трёхсловные фразы (~16 символов, 7 дней) и
/// пропускает четырёхсловные. Словарный оценщик (zxcvbn) НЕ тянем; вместо
/// него отвергается частое слово, добитое цифрами и символами до пола
/// (`BACKUP_PASS_COMMON_ROOTS`).
///
/// Обратное направление (есть файл и пароль, нет мнемоники) упирается в
/// 2^128 и от этой политики не зависит.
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

/// SEC-17: encode V1 (16-байт entropy) или V2 (32-байт). 12-слов
/// идентичен pre-SEC-17 layout (regression-safe).
fn backup_bundle_encode(
    entropy: &[u8],
    dek: &[u8; 32],
    name: &str,
    db: &[u8],
) -> Result<Vec<u8>, FfiError> {
    let name_b = name.as_bytes();
    // `BACKUP-NAME-LEN-ASYMMETRIC-EXPORT`: потолок `BACKUP_NAME_MAX` стоял
    // ТОЛЬКО в decode (`:491`, `:535`), а `validate_identity_name` длину не
    // смотрит вовсе. 257…65535 давали бандл, который отвергал собственный
    // импорт; с 65536 `name_b.len() as u16` молча усекался и граница
    // «имя/БД» внутри бандла уезжала. Для мессенджера, где backup —
    // единственный путь восстановления identity, это тихая потеря аккаунта.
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
        // PROD-FFI-PANIC: вместо `panic!` (барьер UniFFI такую панику ловит,
        // но отдаёт её нетипизированным `InternalException`, а не `FfiError`)
        // возвращаем ошибку вызывающему.
        // Реальный путь (`backup_export`) уже валидирует длину выше (:507),
        // так что это defense-in-depth, а не достижимая ветка в проде.
        other => Err(FfiError::InvalidArgument(format!(
            "backup_bundle_encode: unsupported entropy length {other} (expected 16 or 32)"
        ))),
    }
}

#[derive(Debug)]
struct BundleParts {
    /// SEC-17: variable len (16 для V1, 16/32 для V2).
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

/// IDEXPORT #3 export — собрать **AND-gate** backup identity `name`.
/// `device_dek` (Kotlin из Keystore) распечатывает `<name>.seed`.
/// Восстановление требует И backup-пароля, И мнемоники identity: утёкший
/// файл бесполезен без пароля владельца. Цена — потеря пароля убивает
/// копию даже при целой мнемонике (решение автора 2026-08-12).
///
/// **Контракт:** узел для `name` ДОЛЖЕН быть остановлен (или применён
/// T5 `journal_mode=DELETE`) — `messages.db` читается как файл, WAL-хвост
/// иначе не попадёт (T5 закрывает это до S4-smoke; S2-unit без писателя).
#[uniffi::export]
pub fn backup_export(
    config_dir: String,
    name: String,
    device_dek: Vec<u8>,
    passphrase: String,
) -> Result<Vec<u8>, FfiError> {
    validate_identity_name(&name)?;
    ensure_strong_backup_passphrase(&passphrase)?;
    // SEC-4-cleanup #2: оборачиваем FFI-input DEK в Zeroizing — Vec heap
    // обнулится при drop (FFI-border plaintext leak otherwise).
    let device_dek = Zeroizing::new(device_dek);
    let dek = <[u8; 32]>::try_from(device_dek.as_slice())
        .map_err(|_| FfiError::InvalidArgument("device DEK must be exactly 32 bytes".into()))?;
    let dek = Zeroizing::new(dek);
    let base = PathBuf::from(&config_dir);

    // SEC-13: hashed-stem path + миграция legacy `{name}.seed`/`.identity`
    // если backup_export запущен впервые после апгрейда.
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
    // SEC-17: entropy переменной длины (16 для legacy 12-слов, 32 для
    // high-security 24-слов). backup_bundle_encode определяет V1/V2 по len.
    if entropy_v.len() != mnemonic::ENTROPY_LEN && entropy_v.len() != mnemonic::ENTROPY_LEN_HS {
        return Err(FfiError::Identity(format!(
            "sealed entropy bad len {} (expected 16 or 32)",
            entropy_v.len()
        )));
    }

    let db_path = base.join(&name).join("messages.db");
    // SEC: снапшот через VACUUM INTO (уважает SQLite-блокировки) — прямой
    // fs::read при живом узле мог отдать torn-state mid-transaction
    // (backup с битой/неполной БД).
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

/// IDEXPORT #3 restore phase-1 — расшифровать backup БЕЗ записи на диск.
/// Kotlin: показать `identity` (M2 fingerprint-confirm) → записать
/// `dek` в Keystore → [`backup_import_apply`]. Two-phase устраняет
/// brick-окно DEK-handoff.
#[uniffi::export]
pub fn backup_import_parse(
    blob: Vec<u8>,
    passphrase: String,
    mnemonic: String,
) -> Result<BackupContent, FfiError> {
    let entropy = phrase_entropy(&mnemonic)?;
    let bundle = backup::unwrap(&blob, &passphrase, &entropy)?;
    let parts = backup_bundle_decode(&bundle)?;
    // SEC-17: derive_seeds принимает slice (16 или 32) — HKDF естественно
    // даёт разные seed'ы для разных длин IKM (natural domain-sep).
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

/// IDEXPORT #3 restore phase-2 — записать восстановленную identity.
/// Вызывать ПОСЛЕ записи `content.dek` в Keystore. Порядок записи:
/// **db → seed → identity ПОСЛЕДНИМ** (наличие `<name>.identity` =
/// маркер «restore завершён»; краш до него ⇒ next boot = first-install,
/// чистый повтор import без brick-guard-тупика). `force=false` +
/// существующий `<name>.identity` → `AlreadyExists` (политика
/// replace/add решается в UI, S3).
#[uniffi::export]
pub fn backup_import_apply(
    config_dir: String,
    content: BackupContent,
    force: bool,
) -> Result<(), FfiError> {
    validate_identity_name(&content.name)?;
    let dek = <[u8; 32]>::try_from(content.dek.as_slice())
        .map_err(|_| FfiError::InvalidArgument("backup DEK must be exactly 32 bytes".into()))?;
    // SEC-17: entropy переменной длины (16 для V1 legacy, 32 для V2 HS).
    let entropy_len = content.entropy.len();
    if entropy_len != mnemonic::ENTROPY_LEN && entropy_len != mnemonic::ENTROPY_LEN_HS {
        return Err(FfiError::InvalidArgument(format!(
            "backup entropy must be 16 or 32 bytes (got {entropy_len})"
        )));
    }
    let entropy: &[u8] = &content.entropy;
    let base = PathBuf::from(&config_dir);

    // SEC-13: hashed-stem paths. На restore-сценарии legacy не должно быть
    // (wipeIdentityFiles перед restore удаляет всё *.identity/*.seed); если
    // вдруг есть (краш-после-decode) — миграция всё равно выполнится через
    // identity_path() семантику. Здесь — прямой helper (нет &self).
    migrate_legacy_pair_if_needed(&base, &content.name)?;
    let id_path = identity_file_path(&base, &content.name)?;
    if id_path.exists() && !force {
        return Err(FfiError::AlreadyExists(id_path.display().to_string()));
    }

    // 1) messages.db verbatim. Пусто ⇒ пропускаем (Store::open создаст).
    // Store-папка остаётся под human-name (`<name>/messages.db`) — leak
    // того же уровня, что и `<name>.identity`, но Store API (Store::open
    // через store_path) не имеет SEC-13 в скоупе этой итерации (carry).
    if !content.db.is_empty() {
        let db_path = base.join(&content.name).join("messages.db");
        NodeApi::atomic_write_0600(&db_path, &content.db)?;
    }
    // 2) seed = entropy под backup-DEK (MNEMONIC_AT_REST_DOMAIN).
    let seed_path = seed_file_path(&base, &content.name)?;
    let seed_blob = at_rest::seal(
        entropy,
        &dek,
        MNEMONIC_AT_REST_DOMAIN,
        MNEMONIC_AT_REST_PLACE,
    );
    NodeApi::atomic_write_0600(&seed_path, &seed_blob)?;
    // 3) identity ПОСЛЕДНИМ = commit-marker (re-derive из entropy,
    //    model-A; derive_seeds V1/V2 ↔ BACKUP_BUNDLE_VER).
    let (sign_seed, enc_seed) = mnemonic::derive_seeds(entropy);
    let id = PrivateIdentity::from_seeds(sign_seed, enc_seed);
    // SEC-4: private_bytes() = Zeroizing<[u8;64]>; локальное связывание
    // удерживает Zeroizing-обёртку до конца оператора (зануление при
    // drop), `&id_priv[..]` коэрсит в &[u8] для at_rest::seal.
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
    /// pub) в hex (4032 символа). Нужен там, где сторона должна реконструировать
    /// BOUND identity, чей `hash()` == адрес: roster member-identity, path-table
    /// seed. `public_key_hex` (64B core) остаётся для BLE-auth/Link (Ed25519/
    /// X25519 контексты, адрес не считают).
    pub hybrid_identity_hex: String,
    /// IDEXPORT base-2: 12-словная backup-мнемоника. `Some` ТОЛЬКО при
    /// `identity_create` (модель A) — UI обязан показать сразу (M4).
    /// `None` при `identity_load` (повторно — через `identity_mnemonic`).
    pub mnemonic: Option<String>,
}

/// SEC-BLE: публичные ключи identity, раздельно. Нужны Kotlin-стороне
/// `BleRadioManager` для challenge/response handshake. Проверка
/// **двусторонняя с 2026-09-01** (`SEC-BLE-SYMMETRIC-AUTH` закрыта): central
/// челленджит peripheral, peripheral встречным nonce'ом челленджит central и
/// не ставит `Authed`, пока тот не докажет заявленный id. До этой даты здесь
/// стояло «односторонняя», и это было верно — слово «mutual» вернулось в
/// текст не по невнимательности, а потому что механизм появился.
/// `ed25519_pub` идёт в AUTH_RESPONSE payload (peripheral), а получатель
/// (central) пересчитывает `SHA256(x25519_pub || ed25519_pub)[:16]` для
/// сверки с identity-hash, объявленным в Identity-char. Без X25519 нельзя
/// закрыть identity-substitution attack.
#[derive(Debug, Clone, uniffi::Record)]
pub struct IdentityPublicKeys {
    /// 32 байта raw Ed25519 verifying-key (`PublicIdentity::sign_pub_bytes`).
    pub ed25519_pub: Vec<u8>,
    /// 32 байта raw X25519 public-key (`PublicIdentity::encryption_pub_bytes`).
    pub x25519_pub: Vec<u8>,
}

/// ONBOARD-1-NFC: что дала принятая визитка. Пир к этому моменту уже лежит в
/// `known_destinations` — проверенным и с офлайновым пре-ключом.
#[derive(Debug, Clone, uniffi::Record)]
pub struct IntroCardPeer {
    /// LXMF-адрес пира: 48 hex-символов (24 байта, `ADDRESS_LEN`).
    /// Визитка его не «сообщает», а ДОКАЗЫВАЕТ — ключи в ней пересчитываются
    /// в этот адрес, иначе приём отвергается.
    pub dest_hash_hex: String,
    /// Непроверяемая UI-метка из визитки (может быть пустой) — ровно того же
    /// сорта, что `name=` в контакт-QR. Именем адрес не подтверждается.
    pub display_name: String,
}

/// SEC-BLE: domain-separator для challenge-response подписи.
/// Bind sig к min/BLE/v1 контексту — чтобы подпись с этого канала нельзя
/// было воспроизвести как валидную в любом другом протоколе, где Ed25519
/// ключ той же identity подписывает что-то ещё (announce, MLS, …).
const BLE_AUTH_SIG_DOMAIN: &[u8] = b"min-ble-auth-v1";

/// Полезная нагрузка подписи: `domain || ed_pub(32) || x25519_pub(32) || nonce(32)`.
/// Bind ключей внутрь — чтобы attacker не мог пересадить sig в сценарий с другой
/// claimed identity (relay-style). Длина фиксированная: dom_len + 32+32+nonce_len.
fn ble_auth_sig_payload(ed_pub: &[u8; 32], x25519_pub: &[u8; 32], nonce: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(BLE_AUTH_SIG_DOMAIN.len() + 32 + 32 + nonce.len());
    out.extend_from_slice(BLE_AUTH_SIG_DOMAIN);
    out.extend_from_slice(ed_pub);
    out.extend_from_slice(x25519_pub);
    out.extend_from_slice(nonce);
    out
}

/// SEC-BLE: stateless Ed25519 verify для challenge-response handshake.
///
/// Central-сторона BLE-радио передаёт сюда:
/// - `peer_ed25519_pub` (32B) из AUTH_RESPONSE,
/// - `peer_x25519_pub`  (32B) из AUTH_RESPONSE (для bound payload + sub-check),
/// - `nonce` (32B), который сама сгенерировала и записала в AUTH_CHALLENGE,
/// - `signature` (64B) из AUTH_RESPONSE.
///
/// Возвращает `true` если подпись валидна над
/// `BLE_AUTH_SIG_DOMAIN || ed_pub || x25519_pub || nonce` (см.
/// [`ble_auth_sig_payload`]).
///
/// **Отвечает ровно на «пир владеет этой парой ключей» и ни на что больше.**
/// Привязка пары к объявленному адресу — отдельный вопрос и отдельный вызов,
/// [`NodeApi::ble_identity_binding`]: она требует store'а, а эта функция
/// stateless. Раньше здесь стояло обещание, что второй шаг делает Kotlin по
/// `SHA256(x25519 || ed)[:16]` — **обе половины были ложны** (после `S8c` в
/// хеш входит ещё и ML-DSA, а ширина 24), и именно этот комментарий держал
/// `BLE-AUTH-HASH-PQ-MISMATCH` живым: он выглядел спецификацией.
///
/// Ошибки `InvalidArgument` — если длины ключей/sig/nonce не сошлись;
/// **успешный return `false` =** валидный input, но подпись плохая
/// (= drop peer на Kotlin-стороне).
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

    // Восстановить PublicIdentity из (X25519 || Ed25519) — единственный
    // путь дойти до Ed25519 verify через крейт-API (PublicIdentity::verify
    // под капотом строит verify_strict). Любой parse-error = invalid input.
    let pub_bytes = min_identity::join_core_public(&xk, &ed);
    let public = PublicIdentity::from_bytes(&pub_bytes)
        .map_err(|e| FfiError::InvalidArgument(format!("invalid public key: {e}")))?;

    let payload = ble_auth_sig_payload(&ed, &xk, &nonce);
    Ok(public.verify(&payload, &sig))
}

/// `BLE-IDENTITY-CHAR-WORLD-READABLE` плечо (б): pub-часть эфемерной пары +
/// подпись, возвращены атомарно одним вызовом [`ble_ephemeral_sign`].
///
/// Атомарность — не стиль: раздельные вызовы (сгенерировать пару отдельно от
/// подписи) дали бы РАЗНУЮ пару на каждый вызов под тем же nonce, и sig
/// перестал бы соответствовать ed_pub/x25519_pub в одном сообщении.
#[derive(Debug, Clone, uniffi::Record)]
pub struct BleEphemeralSignature {
    /// 32 байта raw Ed25519 verifying-key одноразовой пары.
    pub ed_pub: Vec<u8>,
    /// 32 байта raw X25519 public-key одноразовой пары.
    pub x25519_pub: Vec<u8>,
    /// 64-байтовая подпись над `ble_auth_sig_payload(ed_pub, x25519_pub, nonce)`.
    pub sig: Vec<u8>,
}

/// `BLE-IDENTITY-CHAR-WORLD-READABLE` плечо (б): подписать BLE-auth
/// challenge/peer-nonce ОДНОРАЗОВОЙ, эфемерной на это рукопожатие парой
/// ключей — вместо долгоживущей identity ([`NodeApi::identity_sign_ble_auth`]).
///
/// Stateless: генерирует свежую Ed25519+X25519 пару, подписывает тот же
/// bound payload, что и долгоживущая identity
/// (`BLE_AUTH_SIG_DOMAIN || ed_pub || x25519_pub || nonce`, см.
/// [`ble_auth_sig_payload`]), возвращает pub-часть и подпись — приватный
/// ключ нигде не сохраняется и выбрасывается вместе с возвратом из функции.
///
/// Годится stateless-форма ровно потому, что каждая сторона подписывает
/// РОВНО один раз за GATT-соединение (peripheral — отвечая на
/// `AUTH_CHALLENGE`, central — отвечая на встречный `peer_nonce`): хранить
/// пару между вызовами незачем, а связывать её со старым долгоживущим
/// identity-hash больше не для чего — привязка к объявленному адресу
/// ([`NodeApi::ble_identity_binding`]) на эфемерных ключах тождественно
/// `UnknownPeer` и на Kotlin-стороне не зовётся вовсе.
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

/// Итог сверки объявленного по BLE адреса с парой ключей из `AUTH_RESPONSE`
/// ([`NodeApi::ble_identity_binding`]).
///
/// **Исходов три, а не два, и это часть контракта.** Булев ответ позволил бы
/// вызывающему схлопнуть «сверять не с чем» в «сверка прошла» — ровно та
/// ошибка, из-за которой `BLE-AUTH-HASH-PQ-MISMATCH` и появился.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum BleIdentityBinding {
    /// ML-DSA-ключ пира нам известен, и `SHA-256(x‖ed‖mldsa)[:ADDRESS_LEN]`
    /// сошёлся с объявленным адресом. Пир — тот, за кого себя выдаёт.
    Verified,
    /// Проверенной (PQ-bound) identity этого адреса у нас нет ⇒ **сверять не с
    /// чем**. Не «ок»: пир остаётся непроверенным, права у него те же, что у
    /// незнакомой визитки (линк есть, путь пишется, личность закроет бандл).
    UnknownPeer,
    /// Пир известен, и предъявленная пара ключей адресу НЕ соответствует ⇒
    /// подмена известного пира. Единственный исход, обязывающий рвать связь.
    Mismatch,
}

/// `ONBOARD-PQ-BOUND-NOT-IN-UI`: получен ли постквантовый ключ пира.
///
/// **Исходов три, а не два, и это часть контракта** — тот же довод, что у
/// [`BleIdentityBinding`]. Булев ответ схлопнул бы «ключ ещё не подтянут» и
/// «мы про этого пира не знаем ничего» в одно `false`, а для человека это
/// разные экраны и разные действия: в первом случае ждать, во втором —
/// знакомиться заново.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum PqBinding {
    /// Гибридный ключ пира получен: адрес закоммичен PQ-частью.
    Bound,
    /// Путь знаем, запись core-only — PQ-бандл ещё НЕ подтянут (A3/A4).
    /// Не «пир без PQ», а «пока нет»: состояние временное и само пройдёт.
    CoreOnly,
    /// Записи о пире нет вовсе. Отличается от [`Self::CoreOnly`] тем, что
    /// ждать нечего — announce от него к нам не приходил.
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

/// Статус исходящего сообщения для history-readback. Зеркалит Android
/// `MsgStatus` (Kotlin маппит как уже делает для `SendStatus`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum MsgStatus {
    Sending,
    /// `PROP-UPLOAD-DELIVERED-ON-TRANSPORT-PROOF`: конверт принят
    /// propagation-нодой НА ХРАНЕНИЕ. Между `Sending` и `Delivered` и ни в
    /// коем случае не `Delivered`: адресат конверт ещё не получал, а узнать об
    /// этом отправителю офлайн-пути неоткуда. Рисовать это отдельным значком
    /// («одна галочка») — 📱-остаток; сегодня UI показывает как `Sending`.
    StoredOnNode,
    Delivered,
    Failed,
    /// Единица 12 («Избранное»): заметка себе. По проводу не ехала, поэтому
    /// у неё НЕТ состояния доставки — UI обязан не рисовать ни галочек, ни
    /// часов. Отдельное значение, а не `Delivered`: перепись чужого статуса
    /// была бы ложью в данных ровно того класса, что снимали единицы 9 и 10.
    Local,
    /// `SEND-WITHOUT-TRANSPORT-NOT-PERSISTED`: сообщение написано при
    /// выключенных транспортах и лежит в очереди до их включения. Не
    /// `Sending`: ничего никуда не летит и лететь не по чему — узел не
    /// запущен. Не `Failed`: письмо живо и уедет само, как только появится
    /// хоть один транспорт.
    AwaitingTransport,
    /// `OFFLINE-WAIT-NOT-DURABLE`: адресат недостижим, и сдать письмо
    /// некому — ни пре-ключа, ни propagation-ноды. Зеркало живого
    /// [`SendStatus::WaitingForPeer`], но поднятое из БД, а не из события.
    ///
    /// Заведено потому, что до него это состояние существовало ТОЛЬКО в
    /// живом событии: история чата собирается из `outbox`, где ждущая строка
    /// неотличима от отправляемой (обе `in_flight`), и после рестарта пузырь
    /// показывал «отправляется» весь остаток backoff'а — до часа.
    ///
    /// Выводится из ПАРЫ (статус не терминален И `waiting_peer_since_ms`
    /// стоит), а не из одной отметки: доставленная строка вправе унести
    /// отметку с собой, и чтение по одной колонке соврало бы у неё.
    WaitingForPeer,
}

/// F5-group-history-ffi: одна строка истории группы из `group_inbox`
/// (incoming MLS app-msg + outgoing SendGroupMessage в одной таблице,
/// `mine` discriminator). Android маппит в `GroupChatMsg` (mine→справа,
/// !mine→слева). Sender = LXMF dest_hash отправителя (16B hex).
#[derive(Debug, Clone, uniffi::Record)]
pub struct GroupHistoryItem {
    pub group_id_hex: String,
    pub sender_hex: String,
    /// `true` = own outgoing (после успешного SendGroupMessage);
    /// `false` = incoming (decrypt из mls_app_msg).
    pub mine: bool,
    /// UTF-8 plaintext сообщения (тот же, что emit'нут в
    /// `NodeEvent::GroupMessageReceived.plaintext`).
    pub text: String,
    pub ts_ms: i64,
    /// `GROUP-CHANNEL-SEND-WITHOUT-TRANSPORT-LOST`: `true` ⇒ сообщение
    /// написано при выключенных транспортах и в сеть ещё не уходило. UI обязан
    /// отличать его от отправленного: пузырь стоит в чате, но «доставлено» о
    /// нём соврало бы.
    pub pending: bool,
}

/// Одна строка истории чата (inbox или outbox) из on-device `messages.db`.
/// Android группирует по `peer_hash_hex` и восстанавливает чаты при старте.
#[derive(Debug, Clone, uniffi::Record)]
pub struct HistoryItem {
    /// outbox.dest_hash / inbox.from_hash, hex (LXMF dest = `ADDRESS_LEN`
    /// = 24 байта ⇒ 48 символов).
    pub peer_hash_hex: String,
    /// true = отправленное (outbox), false = принятое (inbox).
    pub mine: bool,
    pub text: String,
    pub title: Option<String>,
    pub timestamp_ms: i64,
    /// Осмыслен только при `mine=true`; для inbox = `Delivered` (заглушка).
    pub status: MsgStatus,
    pub send_id: Option<String>,
    /// Inbox всегда verified (вставляются только verified, handlers.rs).
    pub verified: bool,
    pub read: bool,
    /// MSGR-REPLY-persist (v7): snapshot цитаты, на которую отвечает
    /// данное сообщение. `None` = не reply. Wire/store byte-symmetric с
    /// `NodeEvent::LxmfReceived.reply_quote` (live-rx) — Android маппит
    /// единообразно в `ChatMsg.replyQuote`.
    pub reply_quote: Option<String>,
    /// MSGR-READ (v8): wall-clock момент применения incoming read-receipt'а
    /// (`outbox.read_at_ms`). `Some` ⇒ UI рисует ✓✓ blue. `None` ⇒
    /// не прочитано. Inbox-строки всегда `None` (Min трактует входящие
    /// как прочитанные при первом открытии чата локально, без штатной
    /// `inbox.read` колонки в HistoryItem).
    pub read_at_ms: Option<i64>,
    /// MSGR-REACT (v9): sender-set LXMF wire-timestamp (секунды, f64) —
    /// identifier строки для wire-реакций. UI передаёт в `send_reaction`
    /// как `target_ts_f64`. `None` = legacy/pre-v8 строка (нельзя
    /// реагировать). Identical на обеих сторонах (см. MSGR-READ S2).
    pub lxmf_timestamp_f64: Option<f64>,
    /// MSGR-REACT (v9): emoji реакции ТЕКУЩЕГО устройства (моя). `None`
    /// если я не реагировал/снял. UI рисует chip под бабблом.
    pub reaction_mine_emoji: Option<String>,
    /// MSGR-REACT (v9): emoji реакции peer'а. `None` если peer не
    /// реагировал/снял. UI рисует chip под бабблом.
    pub reaction_theirs_emoji: Option<String>,
    /// MSGR-EDITDEL (v12): новый text после edit (UTF-8). UI заменяет
    /// `text` в Bubble + рисует «(ред.)» лейбл. `None` = не редактировалось.
    pub edit_content: Option<String>,
    pub edit_at_ms: Option<i64>,
    /// MSGR-EDITDEL (v12): `Some(ts)` ⇒ удалено, UI placeholder.
    pub deleted_at_ms: Option<i64>,
    /// MSGR-ATTACH persist (v17): format-тег ("png"/"jpg"). `ChatMsg.imageType`.
    /// Наличие ⇒ у строки есть картинка (байты грузятся лениво — см. ниже).
    pub image_type: Option<String>,
    /// MSGR-FILE persist (v17): имя файла-вложения (UTF-8 lossy). `ChatMsg.fileName`.
    pub file_name: Option<String>,
    /// PROD-ANDROID-ATTACH-RAM: размер картинки в байтах (без чтения blob).
    /// `history()` БОЛЬШЕ НЕ несёт сами байты (OOM на ≤500 строк) — UI рисует
    /// placeholder по `image_type`/`image_size` и грузит байты лениво через
    /// [`NodeApi::attachment_for`]. `None` = картинки нет.
    pub image_size: Option<u32>,
    /// PROD-ANDROID-ATTACH-RAM: размер файла в байтах. См. `image_size`.
    pub file_size: Option<u32>,
}

/// MSGR-SEARCH: одно совпадение глобального поиска по телам сообщений. Android
/// группирует/листает по `peer_hash_hex` и открывает чат при тапе; `text` —
/// расшифрованное тело совпавшего сообщения для превью.
#[derive(Debug, Clone, uniffi::Record)]
pub struct SearchHit {
    /// inbox.from_hash / outbox.dest_hash, hex (ключ чата, как `HistoryItem`).
    pub peer_hash_hex: String,
    /// true = моё (outbox), false = входящее (inbox).
    pub mine: bool,
    /// Расшифрованное тело совпавшего сообщения (UTF-8 lossy) — для превью.
    pub text: String,
    /// received_at_ms / created_at_ms — UI сортирует/показывает время.
    pub timestamp_ms: i64,
    /// Идентификатор строки в чате (`MSGR-READ/REACT`) для перехода к
    /// конкретному сообщению. `None` = legacy-строка без wire-ts.
    pub lxmf_timestamp_f64: Option<f64>,
}

/// PROD-ANDROID-ATTACH-RAM: лениво загруженные байты вложения одной строки
/// (`NodeApi::attachment_for`). Картинка ИЛИ файл (одно за раз по UX).
#[derive(Debug, Clone, uniffi::Record)]
pub struct AttachmentBlob {
    pub image_bytes: Option<Vec<u8>>,
    pub image_type: Option<String>,
    pub file_name: Option<String>,
    pub file_bytes: Option<Vec<u8>>,
}

/// `min_store::outbox::Status` → FFI `MsgStatus`. delivered_packet и
/// delivered_lxmf схлопываются в Delivered (как live-receipt в NodeViewModel).
///
/// `OFFLINE-WAIT-NOT-DURABLE`: берёт ПАРУ, а не один статус. «Ждём адресата»
/// в `outbox.status` не записано и записано быть не может — строка при этом
/// честно `in_flight`/`pending`; отличает её отметка `waiting_peer_since_ms`.
/// Пара обязательна в обе стороны: без статуса доставленная строка с
/// оставшейся отметкой заявила бы ожидание, без отметки ждущая неотличима от
/// отправляемой — то есть ровно исходный дефект.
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

/// `SEND-WITHOUT-TRANSPORT-NOT-PERSISTED`: снять с ожидания сообщения,
/// написанные при выключенных транспортах, и поставить их в очередь команд
/// стартующего узла.
///
/// **Почему командой, а не отправкой отсюда.** Решение, каким путём едет
/// сообщение, принимает диспетчер `node_loop`: 1-1 (`channel_id_hex == None`)
/// уходит secure-MLS и **не имеет** opportunistic-фолбэка (PQ-BODY-1 P1b),
/// channel-пост идёт прежним путём. Копия этого решения здесь разошлась бы с
/// оригиналом на ближайшей правке; первая версия этой правки ровно так и
/// увела 1-1 мимо secure-роутинга — сообщение уходило в эфир, а адресат его
/// не видел.
///
/// **Почему DELETE до `try_send`.** Индекс `send_id` уникален; send-путь
/// заведёт свою строку под тем же идентификатором, и оставленная запись
/// упёрлась бы в constraint — сообщение молча не сохранилось бы. Обратный
/// порядок стоил бы дубля в ленте у каждого сообщения.
///
/// `AWAITING-TRANSPORT-DRAIN-CAP-64`: перенесено в `min_node::node_loop`
/// (`min-node/src/node.rs::drain_awaiting_transport_at_startup`) — узел сам
/// владеет `store` и диспетчером, разбор идёт напрямую через `handle_command`
/// внутри `min-node`, минуя канал команд, и предела `COMMANDS_BUFFER`
/// (64 строки) больше нет. Абзац — надгробие удалённой отсюда функции
/// `drain_awaiting_transport`: поиск по её имени приводит сюда, к новому месту.
///
/// `GROUP-CHANNEL-SEND-WITHOUT-TRANSPORT-LOST`: отдать узлу сообщения
/// MLS-групп, написанные при выключенных транспортах.
///
/// Строка не удаляется, а лишь теряет пометку — как и у roster-постов.
/// Удаление напрашивалось (узел на отправке пишет свою строку истории,
/// `group_inbox_insert` с `mine = 1`, и две одинаковых были бы поломкой), но
/// **замер 2026-09-03 его отверг**: до этой записи у узла четыре ранних
/// выхода, и один из них — `no known members yet (pending invites)`, то есть
/// «группа из одного», названный срез v1. На той сцене удаление давало
/// `group_history` = 0 строк вместо 1: ровно ту потерю, ради которой строка и
/// заводилась.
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
            tracing::warn!(error = %e, "не удалось прочитать ждущие сообщения групп");
            return;
        }
    };
    let total = entries.len();
    let mut sent = 0usize;
    for entry in entries {
        let Some(send_id) = entry.pending_send_id.clone() else {
            // Выборка идёт по `pending_send_id IS NOT NULL`, так что сюда не
            // попасть; молчать всё равно нельзя — строка застряла бы навсегда.
            tracing::warn!(
                group_inbox_id = entry.id,
                "ждущая строка группы без идентификатора — пропуск"
            );
            continue;
        };
        let cmd = CoreCommand::SendGroupMessage {
            send_id,
            group_id: entry.group_id,
            plaintext: entry.plaintext,
        };
        if commands_tx.try_send(cmd).is_err() {
            // Строка не снята — уйдёт следующим стартом узла.
            tracing::warn!(
                sent,
                total,
                "очередь команд переполнена: остаток ждущих сообщений групп ждёт дальше"
            );
            break;
        }
        sent += 1;
    }
    tracing::info!(sent, total, "разобраны ждущие сообщения групп");
}

/// `GROUP-CHANNEL-SEND-WITHOUT-TRANSPORT-LOST`: разослать посты каналов и
/// roster-групп, написанные при выключенных транспортах.
///
/// Команды строит [`build_roster_post_commands`] — тот же экземпляр решения
/// «чья ветка», которым пользуется [`NodeApi::roster_post`]. `send_id` у копий
/// новые: сколько их будет, знает только состав участников на момент возврата
/// сети, и знать это заранее нельзя.
///
/// Пометка снимается `UPDATE`, а не удалением строки: свою копию roster-поста
/// узел не пишет (`roster_post_insert` вызывается только на входящий пост), и
/// удаление стёрло бы единственный экземпляр написанного.
///
/// Пометка снимается и когда рассылать некому (roster из одного владельца):
/// это ровно тот исход, который онлайн-`roster_post` отдаёт как `Ok` с пустым
/// fan-out'ом. Оставить пост ждущим значило бы показывать «ожидает сети» до
/// первого участника.
fn drain_pending_roster_posts(
    store: &min_store::Store,
    me: &PrivateIdentity,
    commands_tx: &mpsc::Sender<CoreCommand>,
) {
    let rows = match store.roster_posts_list_pending(COMMANDS_BUFFER) {
        Ok(r) if !r.is_empty() => r,
        Ok(_) => return,
        Err(e) => {
            tracing::warn!(error = %e, "не удалось прочитать ждущие посты roster'ов");
            return;
        }
    };
    let total = rows.len();
    let mut sent = 0usize;
    for row in rows {
        let Some(marker) = row.pending_send_id.clone() else {
            tracing::warn!(
                roster_post_id = row.id,
                "ждущий пост без идентификатора — пропуск"
            );
            continue;
        };
        let roster_row = match store.roster_get(&row.roster_id) {
            Ok(Some(r)) => r,
            Ok(None) => {
                tracing::warn!(marker, "roster ждущего поста исчез — пропуск");
                continue;
            }
            Err(e) => {
                tracing::warn!(error = %e, marker, "roster ждущего поста не читается");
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
                tracing::warn!(error = %e, marker, "не удалось собрать копии ждущего поста");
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
            // Ни одна копия не поставилась — пост остаётся ждущим целиком.
            tracing::warn!(
                sent,
                total,
                "очередь команд переполнена: остаток ждущих постов ждёт дальше"
            );
            break;
        }
        if enqueued < wanted {
            // Частичный успех оставляем успехом — как это делает
            // `roster_post` (HUNT-C5): повторная рассылка ВСЕМ дала бы дубли
            // тем, кому копия уже ушла.
            tracing::warn!(
                enqueued,
                wanted,
                "часть копий ждущего поста не поставилась в очередь команд"
            );
        }
        match store.roster_post_clear_pending(&marker) {
            Ok(true) => {}
            Ok(false) => tracing::warn!(marker, "ждущий пост исчез до снятия пометки"),
            Err(e) => tracing::warn!(error = %e, marker, "снять пометку с поста не удалось"),
        }
        sent += 1;
    }
    tracing::info!(sent, total, "разобраны ждущие посты roster'ов");
}

/// Одна готовая копия roster-поста: команда плюс то, что о ней нужно знать
/// отправляющему (идентификатор для квитанции и адресат для «кому не ушло»).
struct RosterPostCopy {
    send_id: String,
    /// LXMF dest-hash получателя этой копии — по нему UI резолвит имя, когда
    /// копия не поставилась в очередь команд.
    dest_hash: [u8; ADDRESS_LEN],
    cmd: CoreCommand,
}

/// Я ли владелец этого roster'а. Роль хранится локально, но сверяется с
/// `owner_identity` строки: одного `my_role` мало, если roster переписали.
fn roster_am_owner(row: &min_store::roster::RosterRow, priv_id: &PrivateIdentity) -> bool {
    row.my_role == RosterRole::Owner && row.owner_identity == priv_id.public_hybrid_bytes()
}

/// Команды одной публикации в roster: у владельца — по копии каждому
/// участнику кроме себя (`rel_from = None`, владелец и есть автор), у
/// участника — одна копия владельцу с `rel_from = свой Ed25519`, которую
/// владелец потом ретранслирует остальным (`prepare_relay_packets`, G-S1).
/// Пустой результат ⇒ раздавать некому: roster состоит из одного владельца.
///
/// Вынесено из [`NodeApi::roster_post`] ради ОДНОГО экземпляра решения «чья
/// ветка». `GROUP-CHANNEL-SEND-WITHOUT-TRANSPORT-LOST`: те же команды строит
/// startup-drain для постов, написанных без транспорта, и вторая копия этого
/// решения разошлась бы с первой на ближайшей правке — ровно так первая
/// версия `drain_awaiting_transport` увела 1-1 мимо secure-роутинга.
///
/// G-S1: `rel_from` — 32B Ed25519 verifying-key участника (ровно 64 hex).
/// Hybrid-байты владельца сюда НЕ годятся: `parse_rel_from_slice` отбросил бы
/// их по длине, и атрибуция терялась бы безмолвно.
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

/// Сторона Link-сессии. Сейчас узел эмитит только Responder
/// (initiator-side keepalive не wired).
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

/// FFI-зеркало `min_packet::ProofKind`. `Packet` — Layer-3 receipt (узел получил
/// и расшифровал), `Lxmf` — application-level (LXMF-парсер + verify прошли).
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

/// FFI-зеркало `min_node::SendStatus`. `Delivered` приходит дважды —
/// отдельно для Packet и Lxmf PROOF. Caller может игнорировать Packet-вариант,
/// если интересует только финальный application-ack.
#[derive(Debug, Clone, uniffi::Enum)]
pub enum SendStatus {
    Queued,
    Resolving,
    Sending,
    /// Конверт принят propagation-нодой на хранение (её прикладной вердикт,
    /// НЕ транспортный proof). Терминальный статус офлайн-пути: следующего
    /// события по этой строке не будет — вручение адресату отправителю не
    /// сообщает никто.
    StoredOnNode,
    /// `PREKEY-NO-USER-SURFACE`: прямой путь не сложился, офлайн-плечо не
    /// собралось — письмо ждёт возвращения адресата. Не ошибка и не конец:
    /// строка живёт в очереди до `queue_ttl_secs` (7 суток) и уедет сама.
    /// UI обязан отличать это от `Sending`: раньше оба выглядели часами «в
    /// пути», и разницы между «отправляем прямо сейчас» и «ждём неделю» у
    /// пользователя не было.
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

/// MSGR-ATTACH/FILE R4b: одно вложение для FFI/Kotlin. Для image
/// `name` = тип ("png"/"jpg"/"webp"); для файла `name` = имя файла.
/// `bytes` — сырой контент (Kotlin `ByteArray`).
#[derive(Debug, Clone, uniffi::Record)]
pub struct Attachment {
    pub name: String,
    pub bytes: Vec<u8>,
}

/// Шаг 6 S3: outbound BLE-чанк ИЗ ядра К Kotlin-радио. Kotlin
/// long-poll'ит `recv_ble_outbound` и пишет `chunk` пиру `to`
/// (identity-hash шириной `ADDRESS_LEN` = 24 байта, D2) через GATT.
#[derive(Debug, Clone, uniffi::Record)]
pub struct BleOutboundChunk {
    pub to: Vec<u8>,
    pub chunk: Vec<u8>,
}

// ──────────────── ROSTER R-S3: FFI-shapes (MSGR-CHANNEL/GROUP) ────────────────

/// Mirror `min_store::roster::RosterPolicy` для UniFFI.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum FfiRosterPolicy {
    Group,
}

/// Mirror `min_store::roster::RosterRole` для UniFFI.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum FfiRosterRole {
    Owner,
    Admin,
    Member,
}

/// Возврат `roster_create` — id + invite-blob (caller-стороне сразу есть что
/// отдать в QR-share, без отдельного `roster_share` вызова).
#[derive(Debug, Clone, uniffi::Record)]
pub struct RosterCreatedInfo {
    pub roster_id_hex: String,
    pub invite_bytes: Vec<u8>,
}

/// Запись roster'а для FFI/UI.
#[derive(Debug, Clone, uniffi::Record)]
pub struct RosterInfo {
    pub roster_id_hex: String,
    /// Hex hybrid-identity владельца: [`min_identity::HYBRID_PUBLIC_LEN`] байт
    /// (X25519 ‖ Ed25519 ‖ ML-DSA-65 pub) = 4032 символа. Ключевой материал,
    /// **не адрес** — адресовать owner'а этим нельзя, см.
    /// [`RosterInfo::owner_dest_hash_hex`].
    pub owner_identity_hex: String,
    /// ROSTER-DESTHASH: LXMF delivery-dest владельца ([`ADDRESS_LEN`] байт,
    /// hex) — **адрес**, на который уходит `send_roster_leave`. Считает Rust
    /// ([`lxmf_dest_hash_hex`]); UI берёт готовым и ничего не пересчитывает.
    pub owner_dest_hash_hex: String,
    pub name: String,
    pub policy: FfiRosterPolicy,
    pub my_role: FfiRosterRole,
    pub created_at_ms: i64,
    pub joined_at_ms: i64,
}

/// Запись участника roster'а.
#[derive(Debug, Clone, uniffi::Record)]
pub struct RosterMemberInfo {
    /// Hex hybrid-identity участника: [`min_identity::HYBRID_PUBLIC_LEN`] байт
    /// = 4032 символа. Ключевой материал, **не адрес**; для адресации есть
    /// [`RosterMemberInfo::member_dest_hash_hex`].
    pub member_identity_hex: String,
    /// ROSTER-DESTHASH: LXMF delivery-dest участника ([`ADDRESS_LEN`] байт,
    /// hex) — **адрес**, на который уходит `send_roster_remove`. Считает Rust
    /// ([`lxmf_dest_hash_hex`]); UI берёт готовым и ничего не пересчитывает.
    pub member_dest_hash_hex: String,
    pub role: FfiRosterRole,
    pub added_at_ms: i64,
}

/// HUNT-C5: результат [`NodeApi::roster_post`] owner-fan-out'а.
///
/// `send_ids` — по одному на успешно поставленную в очередь отправку (caller
/// коррелирует с `SendReceipt`). `skipped_members` — **LXMF dest_hash** (hex,
/// 48 символов = `ADDRESS_LEN` 24 байта) участников, которым fan-out НЕ поставился из-за переполнения
/// command-буфера (`try_send` Full): пост до них не дошёл и авто-ретрая нет ⇒
/// UI резолвит имя по dest_hash и показывает «кому не доставлено»
/// (`HUNT-C5-residual`). Пусто = доставлено всем. Member-side пост (не-owner)
/// всегда даёт `skipped_members` пустым (одна отправка owner'у; частичного
/// fan-out там нет).
#[derive(Debug, Clone, uniffi::Record)]
pub struct RosterPostOutcome {
    pub send_ids: Vec<String>,
    pub skipped_members: Vec<String>,
}

/// GROUP-ROLES S7: одна `(member, role)` пара в [`NodeEvent::GroupRolesSnapshot`].
/// `dest_hash_hex` — LXMF dest-hash члена (hex, lowercase); `role` —
/// стабильный wire-байт `Role::to_u8` (0=Owner/1=Admin/2=Member).
#[derive(Debug, Clone, uniffi::Record)]
pub struct GroupMemberRole {
    pub dest_hash_hex: String,
    pub role: u8,
}

/// R-S4: один persisted channel-post (history hydrate для UI-4).
#[derive(Debug, Clone, uniffi::Record)]
pub struct ChannelPostInfo {
    pub roster_id_hex: String,
    pub source_hash_hex: String,
    pub content: String,
    pub lxmf_timestamp_f64: f64,
    pub received_at_ms: i64,
    /// `GROUP-CHANNEL-SEND-WITHOUT-TRANSPORT-LOST`: `true` ⇒ пост написан при
    /// выключенных транспортах и ещё не разослан. См. [`GroupHistoryItem::pending`].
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

/// FFI-уровневое событие. Аналог `min_node::NodeEvent` с UTF-8 lossy
/// decoded строками вместо `Vec<u8>` (Kotlin work с `String` приятнее).
#[derive(Debug, Clone, uniffi::Enum)]
pub enum NodeEvent {
    AnnounceReceived {
        destination_hash_hex: String,
        /// ANNOUNCE-A5: `null`, пока PQ-бандл пира не подтянут — слим-визитка
        /// ML-DSA-ключа не несёт, а без него адрес не пересчитывается.
        /// Контакт идентифицируется `destination_hash_hex`, он есть всегда.
        identity_hash_hex: Option<String>,
        /// `app_data` reference RNS, обычно — отображаемое имя узла.
        /// MSGR-PROFILE: декодированное display-name пира (из profile-v1
        /// app_data либо legacy plain-name fallback). Kotlin кладёт в
        /// `ContactStore.cachedName`.
        app_data: String,
        /// MSGR-PROFILE: статус пира из announce (profile-v1). Пуст, если
        /// пир не задал статус или прислал legacy plain-name announce.
        /// Kotlin кладёт в `ContactStore.cachedStatus`.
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
        /// MSGR-REPLY R2: цитата-сниппет (`None` = обычное сообщение).
        reply_quote: Option<String>,
        /// MSGR-ATTACH R4b: изображение (`name`=тип). `None` нет.
        image: Option<Attachment>,
        /// MSGR-FILE R4b: файлы-вложения (`name`=имя файла).
        files: Vec<Attachment>,
        /// MSGR-ATTACH-progress receiver-bar: `Some(rhash_hex)` ⇒ сообщение
        /// пришло через Resource-over-Link (крупное вложение). Android
        /// сохраняет в `ChatMsg.rhashHex` и матчит против
        /// `ResourceReceiveProgress.rhash_hex` для отрисовки прогресс-бара.
        resource_rhash_hex: Option<String>,
        /// UX-D-3: пакет шёл через ретрансляторы (transport hops > 0).
        /// Android рисует «↔↔» иконку на bubble.
        via_relay: bool,
    },
    PeerConnected {
        addr: String,
    },
    PeerDisconnected {
        addr: String,
    },
    /// Link-сессия установлена. Сейчас всегда `role=Responder` (initiator
    /// keepalive не wired — известный лимит Phase 2, задача Task #31).
    LinkEstablished {
        link_id_hex: String,
        role: LinkRole,
    },
    /// G7: initiator идентифицировался через LINK_IDENTIFY proof. UI/app может
    /// lock'нуть TOFU-binding (carry — UI consumer не wired).
    LinkIdentified {
        link_id_hex: String,
        /// X25519_pub(32) ‖ Ed25519_pub(32) — 128 hex chars.
        pubkey64_hex: String,
    },
    /// Прогресс/итог исходящего LXMF (Stage-4 Phase 3a). `send_id` ↔
    /// строка, возвращённая из `send_lxmf()`.
    SendReceipt {
        send_id: String,
        status: SendStatus,
    },
    /// A-S4c2: PQXDH→MLS secure session с пиром установлен. UI поднимает
    /// shield (A-S4d). `dest_hex` = LXMF dest пира в hex.
    SecureSessionEstablished {
        dest_hex: String,
        role: LinkRole,
    },
    /// A-S4c2: secure session НЕ установлен (timeout/identity-binding/
    /// MLS-error/LP rejected). UI снимает «устанавливается…».
    SecureSessionFailed {
        dest_hex: String,
        reason: String,
    },
    /// MSGR-ATTACH-progress: прогресс отправки крупного вложения
    /// (Resource-over-Link, sender-side). `progress ∈ [0.0..1.0]`. UI
    /// показывает LinearProgressIndicator в Bubble отправителя.
    ResourceSendProgress {
        send_id: String,
        progress: f32,
    },
    /// MSGR-ATTACH-progress-rx: прогресс ПРИЁМА крупного вложения
    /// (Resource-over-Link, recipient-side). `progress ∈ [0.0..1.0]`.
    /// У receiver'а нет send_id, ключ = `rhash_hex` (32 hex chars).
    /// UI рисует placeholder при первом событии, удаляет при следующем
    /// LxmfReceived от того же source (когда payload собрался).
    ResourceReceiveProgress {
        rhash_hex: String,
        progress: f32,
    },
    /// MSGR-READ: incoming read-receipt применён — UI должен пометить
    /// outbox-сообщения к `peer_hash_hex` с `lxmf_timestamp <=
    /// read_to_f64` как прочитанные (✓✓ blue в Bubble). `count` =
    /// число помеченных строк (0 = idempotent re-mark).
    ReadReceiptApplied {
        peer_hash_hex: String,
        read_to_f64: f64,
        count: u64,
    },
    /// MSGR-REACT (fresh-outbox-ts fix): сразу после `outbox_set_lxmf_
    /// timestamp` UI получает Rust-exact wire-ts свежеотправленного
    /// сообщения. UI патчит `ChatMsg.lxmfTimestampF64` по `send_id` —
    /// после этого React на свеже-отправленное (peer→моё И self-react)
    /// работает live без рестарта app.
    OutboxLxmfTimestampSet {
        send_id: String,
        ts_f64: f64,
    },
    /// MSGR-REACT: реакция применена к outbox/inbox-строке — UI рисует
    /// emoji-чип под бабблом с `lxmf_timestamp == target_ts_f64`.
    /// `side` определяет какой slot: Mine (наша реакция, local-echo
    /// SendReaction либо чужая в редком self-react кейсе) либо Theirs
    /// (peer'ова). `emoji=""` ⇒ unreact (UI убирает чип). `count`=0 ⇒
    /// store не нашёл target_ts (legacy/pre-v9 row); UI обычно показывает
    /// оптимистично.
    ReactionApplied {
        peer_hash_hex: String,
        target_ts_f64: f64,
        emoji: String,
        side: ReactionSide,
        count: u64,
    },
    /// MSGR-CHANNEL C-S2: принят channel-post. `source_hash_hex` =
    /// dest-hash owner'а (verified sender == roster.owner_identity на
    /// Rust-стороне). UI рисует пост в roster-view (НЕ в DM). Empty
    /// content = legal post (Telegram-стиль: один эмодзи может быть
    /// «фото»+caption-only — пока не поддерживаем). content = UTF-8
    /// текст; стрипнутые из verified=false помещаются СЮДА не попадают
    /// (LxmfOutcome::from_parsed обнуляет channel_id для !verified).
    ChannelPostReceived {
        roster_id_hex: String,
        source_hash_hex: String,
        timestamp_unix: f64,
        content: String,
        /// MSGR-GROUP G-S1: hex Ed25519 pubkey оригинального автора если
        /// post пришёл через owner-relay (group-policy). UI рисует «Bob:».
        /// `None` для прямых owner-постов / каналов.
        relayed_from_hex: Option<String>,
    },
    /// MSGR-EDITDEL B3: peer редактирует своё сообщение к нам. UI обновляет
    /// Bubble с `lxmf_timestamp_f64 == target_ts_f64` от `peer_hash_hex`:
    /// заменить text на `new_content` + показать «(ред.)» лейбл.
    /// `count`=0 ⇒ store не нашёл target (legacy/pre-v12 row).
    EditApplied {
        peer_hash_hex: String,
        target_ts_f64: f64,
        new_content: String,
        edit_at_ms: i64,
        count: u64,
    },
    /// MSGR-EDITDEL B3: peer удаляет своё сообщение к нам. UI заменяет
    /// Bubble placeholder'ом «(удалено)»; original content всё ещё в
    /// store (carry — tombstone-wipe возможен позже).
    DeleteApplied {
        peer_hash_hex: String,
        target_ts_f64: f64,
        deleted_at_ms: i64,
        count: u64,
    },
    /// MSGR-TYPING: peer прислал typing-marker. UI показывает «X печатает…»
    /// 8 секунд; каждый новый event продлевает таймер. Verified-only.
    TypingReceived {
        peer_hash_hex: String,
    },
    /// SCRSEC-2 A: peer прислал screen-policy. UI персистит per-conversation
    /// и FLAG_SECURE'ит экран чата с этим пиром. Verified-only.
    ScreenPolicyReceived {
        peer_hash_hex: String,
        no_screenshot: bool,
        /// FWD-POLICY (единица 15): второй флаг того же policy-сообщения —
        /// peer просит не выносить его сообщения из чата. UI прячет действия,
        /// которые копируют чужое сообщение наружу (сегодня это «Сохранить в
        /// избранное»). Старый клиент флага не шлёт ⇒ `false`.
        no_forward: bool,
    },
    /// MSGR-PROFILE (единица 16): peer прислал свой микро-аватар (WebP,
    /// ≤ `min_lxmf::MAX_AVATAR_BYTES`). UI кладёт его в карточку контакта и
    /// рисует вместо инициала. Verified-only.
    AvatarReceived {
        peer_hash_hex: String,
        avatar: Vec<u8>,
    },
    /// SCRSEC-2 уведомление: peer сделал скриншот нашего чата. UI показывает
    /// строку «N сделал скриншот». Verified-only.
    ScreenshotTaken {
        peer_hash_hex: String,
    },
    /// FT-net4 bug-2/7 (sealed inbound spool, M4): входящее DM ушло в sealed
    /// spool, пока DEK залочен (приложение свёрнуто). Контент НЕ несём (доедет
    /// на drain после unlock) — только `source_hash_hex` для контент-less
    /// нотификации «новое сообщение [от X]». MinService (FGS) постит её в фоне.
    BackgroundMessageSpooled {
        source_hash_hex: String,
    },
    /// GROUP-leave-wire S2: owner получил от member'а сигнал «я выхожу».
    /// node.rs уже выполнил `roster_remove_member`. UI обновляет список.
    /// `member_source_hash_hex` = truncated 16B dest_hash отправителя.
    RosterMemberLeft {
        roster_id_hex: String,
        member_source_hash_hex: String,
    },
    /// `ONBOARD-3` join-wire: owner проверил подпись инвайта в join-request'е
    /// и завёл вступившего по ссылке членом (node.rs уже выполнил
    /// `roster_add_member`). UI обновляет список members.
    /// `member_source_hash_hex` = truncated 16B dest_hash вступившего.
    RosterMemberJoined {
        roster_id_hex: String,
        member_source_hash_hex: String,
    },
    /// GROUP-remove-wire S2: owner roster'а удалил member M; этот event
    /// эмитится у member'а **не равного M** (другой участник). node.rs уже
    /// выполнил `roster_remove_member`. UI обновляет список members.
    /// `member_identity_hex` = 64B pubkey исключённого (128 hex char).
    RosterMemberRemoved {
        roster_id_hex: String,
        member_identity_hex: String,
    },
    /// GROUP-remove-wire S2: меня удалили из roster R. node.rs выполнил
    /// `roster_delete(R)` локально. UI закрывает RosterViewScreen и
    /// скрывает roster из списка.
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
    /// GROUP-FS F4: MLS-группа создана локально (через `create_group`-команду
    /// либо через handle_welcome от owner'а). `group_id_hex` = `Session::
    /// group_id_bytes` (hex). `members_hex` — известные на этот момент
    /// LXMF dest-хеши членов (hex, включая нас). Owner после create_group:
    /// `members=[me]`; member после Welcome: `members=[owner, me]`.
    ///
    /// F11-S1: `previous_membership` — sticky-флаг (rejoin distinction).
    /// `true` ⇒ rejoin (был tombstone от F9 leave/remove); `false` ⇒
    /// fresh-join либо owner. UI: при `true` рисует разделитель «новые
    /// сообщения с [этого Welcome]».
    GroupCreated {
        group_id_hex: String,
        members_hex: Vec<String>,
        previous_membership: bool,
    },
    /// `GROUP-UNPINNED-WELCOME-JOINS-SILENTLY`: приглашение в группу пришло
    /// от того, чьего ключа в пине нет, и узел **не вступил**. UI показывает
    /// строку вопроса: кто прислал (`sender_hex`), в какую группу и чьим
    /// именем она названа. Ответ — `answer_group_invite`; `GroupCreated`
    /// придёт только после «да».
    ///
    /// **Уведомления на это событие не порождать** — это часть правила, а не
    /// оформление: уведомление остаётся за приглашением по QR, иначе
    /// посторонний получал бы шторку человека за цену одного сообщения.
    GroupInviteOffered {
        sender_hex: String,
        group_id_hex: String,
        owner_dest_hex: String,
        /// Всегда `true` на этом пути: без пина адрес из binding'а ничем не
        /// связан со стоящим рядом ключом. UI пишет «владелец не подтверждён»
        /// и держит пометку всё время жизни группы.
        owner_unverified: bool,
        /// Сколько прежних приглашений от этого же отправителя эта строка
        /// заместила (на отправителя приходится ровно одна строка).
        superseded: u32,
    },
    /// `GROUP-UNPINNED-WELCOME-JOINS-SILENTLY`: приглашения от отправителей,
    /// которым в очереди вопросов места нет, не показываются вовсе. Это
    /// единственная агрегатная строка под списком; `count` — сколько РАЗНЫХ
    /// отправителей отклонено в текущем окне. Самим отправителям не уходит
    /// ничего: отказ, который отвечает, подтверждал бы, что адрес живой.
    GroupInvitesRefused {
        count: u64,
    },
    /// GROUP-FS F4: pending-invite истёк (1h TTL). UI рисует «не удалось
    /// пригласить X». Внутри этого часа `kp_req` повторялся автоматически
    /// (тик 5 с), так что истечение = адресат не ответил ни разу.
    GroupMemberInviteFailed {
        group_id_hex: String,
        member_source_hash_hex: String,
        reason: String,
    },
    /// GROUP-FS F5: входящее application-сообщение группы расшифровано.
    /// UI находит чат по `group_id_hex`, рисует от `sender_hex` UTF-8
    /// `plaintext`. MLS-внутренний sender-verify уже выполнен; LXMF
    /// transport-verify дополнительно защищает указатель на сессию.
    GroupMessageReceived {
        group_id_hex: String,
        sender_hex: String,
        plaintext: Vec<u8>,
    },
    /// GROUP-FS F6 S2: новый член добавлен в группу (owner-side).
    /// UI рисует «Y добавил{ся,ась} в группу». `new_epoch` — текущая
    /// epoch для диагностики/F9 rejoin distinction.
    GroupMemberAdded {
        group_id_hex: String,
        member_dest_hash_hex: String,
        new_epoch: u64,
    },
    /// `GROUP-CONTROL-NO-APPLY-ACK`: `member_dest_hash_hex` confirmed
    /// (`min:group_ack`) it applied the Welcome/Commit we sent it. UI
    /// transition (decision 2026-09-14): "Приглашён" (`GroupMemberAdded`) →
    /// "В группе" (this event) — exactly two states, no intermediate.
    GroupMemberJoinConfirmed {
        group_id_hex: String,
        member_dest_hash_hex: String,
        epoch: u64,
    },
    /// GROUP-FS F6 S2: receiver-side эмит после `apply_commit` —
    /// существующий член продвинулся к новой epoch'е. UI: «состав
    /// группы обновлён» (конкретное add/remove diff = F11 carry).
    GroupCommitApplied {
        group_id_hex: String,
        new_epoch: u64,
    },
    /// GROUP-FS F8 S1: член удалён из группы (owner-side эмит после
    /// `remove_member` + Commit fan-out). UI рисует «X удалил Y» +
    /// дропает удалённого из своего GroupStore. Удалённый сам узнаёт
    /// через `GroupCommitApplied` (forward-secrecy: его MLS-сессия
    /// прекращает расшифровывать новые сообщения).
    GroupMemberRemoved {
        group_id_hex: String,
        member_dest_hash_hex: String,
        new_epoch: u64,
    },
    /// `GROUP-ADMIN-REMOVE-NO-CRED-MAP`: `remove_group_member` отказано,
    /// состав группы НЕ изменился.
    ///
    /// UI обязан вернуть строку участника в исходное состояние и показать
    /// `reason`. До этого события отказ жил только в Rust-логе: кнопка
    /// «удалить» не делала ничего и молчала об этом.
    ///
    /// `reason` — человекочитаемый текст, ветвиться по нему нельзя.
    /// Практически причин три: credential участника нам неизвестен (мы его не
    /// приглашали и вступили не по его Welcome'у), участник — владелец
    /// группы, участник — мы сами (для себя есть `leave_group`).
    GroupMemberRemoveFailed {
        group_id_hex: String,
        member_dest_hash_hex: String,
        reason: String,
    },
    /// GROUP-FS F8 S2: self leave-эмит. Локальный state дропнут; UI
    /// должен убрать чат из списка + `GroupStore.forget(group_id)`.
    GroupLeft {
        group_id_hex: String,
    },
    /// GROUP-FS F8 S2: receiver-side эмит на incoming `min:mls_left` hint
    /// от уходящего члена. UI рисует «X покинул(а) группу» (НЕ MLS-Commit;
    /// epoch group'ы у meta-получателя не продвигается — нужен следующий
    /// owner Remove). `member_identity_hash_hex` = identity-уровень
    /// (зеркало `GroupMessageReceived.sender_hex`).
    GroupMemberLeft {
        group_id_hex: String,
        member_identity_hash_hex: String,
    },
    /// GROUP-FS F9 S3: kicked-side эмит на incoming `min:mls_kicked` hint
    /// от owner'а. Локальный state дропнут (tombstone-leave); UI должен
    /// убрать чат из списка + `GroupStore.forget(group_id)` + (опц.)
    /// показать toast «вы удалены из X». Mirror `GroupLeft` self-action.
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
    /// Роль `target_dest_hash_hex` по состоянию группы сменилась на
    /// `new_role` (0=Owner/1=Admin/2=Member) после применённого commit'а.
    /// UI обновляет roster-бейдж участника. Отвергнутые commit'ы сюда не
    /// приходят.
    GroupRoleChanged {
        group_id_hex: String,
        target_dest_hash_hex: String,
        new_role: u8,
    },
    /// GROUP-ROLES S7: snapshot-ответ на [`NodeApi::request_group_roles`].
    /// `members` — роли запрошенных членов, как их читает `F` над текущим
    /// состоянием группы; `open` — openness группы (Member вправе инвайтить ⇔ open).
    /// `my_invite_role` (`GROUP-BURST-ANCHOR-FROM-RATCHET-TREE` S5) — наша
    /// собственная invite-авторизованная роль ПРЯМО СЕЙЧАС (wire-байт,
    /// 0=Owner/1=Admin/2=Member) — то, что `F` даёт ключу нашего листа.
    /// UI гидрирует per-member бейджи и считает
    /// affordances (`GroupPerms.canInvite`) по нему, а не по `members[self]`.
    /// Unknown group ⇒ пустой `members` + `open=false` + `my_invite_role=2`.
    /// Live-дельты — `GroupRoleChanged`.
    GroupRolesSnapshot {
        group_id_hex: String,
        members: Vec<GroupMemberRole>,
        open: bool,
        my_invite_role: u8,
        /// Only the inviter has confirmed the epoch we joined at —
        /// the chat shows the banner while this holds.
        only_inviter_vouches: bool,
    },
    /// GROUP-FS F10 S1: ack после `block_group_member`. UI добавляет
    /// `member_dest_hash_hex` в локальный blocklist (incremental cache).
    /// `inserted=false` ⇒ state did not change here: an idempotent repeat or a
    /// [`NodeApi::request_group_blocklist`] hydration. The UI adds the member
    /// either way (Set semantics); ignoring it would lose the hydration.
    GroupMemberBlocked {
        group_id_hex: String,
        member_dest_hash_hex: String,
        inserted: bool,
    },
    /// GROUP-FS F10 S1: ack после `unblock_group_member`. Зеркало
    /// [`Self::GroupMemberBlocked`].
    GroupMemberUnblocked {
        group_id_hex: String,
        member_dest_hash_hex: String,
        removed: bool,
    },
    /// GROUP-FS F10 S2: `add_group_member` отвергнут потому что target
    /// заблокирован в этой группе. UI: «нельзя пригласить — пользователь
    /// заблокирован». Mirror `GroupMemberInviteFailed`-style.
    GroupMemberBlockedReject {
        group_id_hex: String,
        member_dest_hash_hex: String,
    },
    /// GROUP-FS F10 S4: ack после `generate_invite_token`. UI собирает QR
    /// `min://invite?gid=<group_id_hex>&inviter=<self_hex>&key=<inviter_key_hex>&token=<token_hex>`.
    ///
    /// `GROUP-FABRICATED-IN-OWNERS-NAME`: `inviter_key_hex` — 64 hex-символа
    /// Ed25519-ключа подписи этого узла. Без него сканирующий не может
    /// отличить группу приглашающего от группы, сфабрикованной от его имени.
    InviteTokenGenerated {
        group_id_hex: String,
        inviter_key_hex: String,
        token_hex: String,
    },
    /// GROUP-FS F10 S4: incoming `min:qr_invite` validated на owner-side.
    /// kp_req к scanner'у отправлен; UI получит обычный `GroupMemberAdded`,
    /// scanner — `GroupCreated` (welcomed-path) после Welcome. Event служит
    /// logging-only (UI rarely shows этот хинт).
    QrInviteAccepted {
        group_id_hex: String,
        scanner_dest_hash_hex: String,
    },
    /// `PKT-F10d` **G1**: ход подтяжки почты с propagation-ноды
    /// ([`NodeApi::sync_propagation`]).
    ///
    /// Плоский вид core-энума `PropagationSyncStatus` — UniFFI не носит
    /// вложенные enum'ы с данными через границу дёшево, а UI всё равно
    /// показывает одну строку состояния. `state` — **стабильные** строки,
    /// Kotlin матчит по ним:
    /// - `"no_node"` — забирать неоткуда (нода не настроена, путь неизвестен,
    ///   либо она объявила, что почту не хранит); причина в `reason`;
    /// - `"linking"` — поднимаем Link к ноде;
    /// - `"requested"` — список запрошен;
    /// - `"offered"` — нода ответила: `available` предложено в этой странице,
    ///   `wanted` из них запрошено. Страниц за один синк может быть несколько
    ///   (`"requested"` → `"offered"` повторяются), пока очередь не кончится;
    ///   `available > wanted` — часть предложенного уже запрашивалась в этом
    ///   синке (концом это не является), а `wanted = 0` — гарантированный
    ///   конец: просить больше нечего;
    /// - `"failed"` — отказ ноды или обрыв, причина в `reason`.
    ///
    /// Терминального «синк завершён» нет намеренно: тела приезжают отдельными
    /// Resource'ами и появляются обычными [`NodeEvent::LxmfReceived`].
    PropagationSyncState {
        state: String,
        available: u32,
        wanted: u32,
        reason: String,
    },
    /// A-S1 S4a: responder обнаружил MLS-state drift через restore-LR.
    /// UI должен показать «Сессия с этим контактом рассинхронизирована.
    /// Сбросить и начать заново?» и (по Reset) вызвать
    /// [`NodeApi::reset_ratchet`] с тем же `peer_credential_pk_hex`.
    /// Эпохи приведены для диагностики (UI может показать «N vs N»).
    SessionDesyncDetected {
        peer_credential_pk_hex: String,
        own_epoch: u64,
        peer_epoch: u64,
    },
    /// `PROP-ACK-MVP`: announce propagation-ноды — зеркало
    /// [`min_node::NodeEvent::PropagationNodeAnnounced`]. Отдельно от
    /// `AnnounceReceived`, чтобы Kotlin мог построить список нод БЕЗ
    /// авто-выбора первой услышанной.
    PropagationNodeAnnounced {
        destination_hash_hex: String,
        /// Узел принимает почту прямо сейчас; `false` — показать бейдж «не
        /// принимает почту сейчас», выбор не блокировать.
        enabled: bool,
        /// Стоимость PoW в битах, которую узел требует за заливку.
        stamp_cost: u32,
        /// Имя узла для UI. Может быть пустым.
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

/// MSGR-REACT: какой из двух reaction-слотов в строке. Зеркало
/// [`min_store::ReactionSide`] для UniFFI binding (Kotlin enum).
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

/// Конвертация core-event → FFI-event. `None` зарезервирован для core-
/// вариантов без FFI-mirror'а (на текущий момент таких нет — все события
/// проходят); `recv_event` всё равно фильтрует `None`'ы прозрачно как
/// forward-compat страховку для будущих internal-only вариантов.
fn convert_core_event(core: CoreEvent) -> Option<NodeEvent> {
    let ev = match core {
        // ANNOUNCE-A3b: подтяжка PQ-ключей пира — внутреннее дело протокола.
        // UI про неё знать не обязан (пользователь не выбирает, качать ли
        // ключи), поэтому это первые варианты БЕЗ FFI-зеркала — ровно тот
        // случай, под который `None` здесь и зарезервирован. Потребитель —
        // A4 (ленивая подтяжка) внутри `node_loop`.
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
            // MSGR-PROFILE: app_data — profile-v1 (name+status) либо legacy
            // plain-name; decode различает по тегу и делает fallback.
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
        } => NodeEvent::GroupMessageReceived {
            group_id_hex: hex::encode(&group_id),
            sender_hex: hex::encode(sender),
            plaintext,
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
        // `PKT-F10d` G1: плоский вид `PropagationSyncStatus`. Строки состояния
        // задаются ЗДЕСЬ и являются контрактом с Kotlin — менять их нельзя,
        // не поправив UI.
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

/// `PROP-ACK-MVP`: `convert_core_event` — приёмка FFI-конвертации напрямую, без
/// node_loop (функция не `pub`, поэтому тест внутри крейта, как
/// `logcat_filter_tests` выше, а не в `tests/*` — интеграционный тест не видит
/// приватную функцию, а делать её публичной ради теста было бы более широким
/// диффом, чем нужно).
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
        let ev = convert_core_event(core).expect("PropagationNodeAnnounced имеет FFI-зеркало");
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
            other => panic!("ожидался PropagationNodeAnnounced, получено {other:?}"),
        }
    }

    /// Контрфакт по счётчику вариантов: обычный `AnnounceReceived` (без
    /// PN-визитки, разбор которой живёт в `min-node`, не здесь) обязан
    /// продолжать конвертироваться в СВОЙ вариант, а не в
    /// `PropagationNodeAnnounced` — конвертация 1:1, новая ветка ничего не
    /// отбирает у соседней.
    #[test]
    fn announce_received_still_converts_to_its_own_variant() {
        let destination_hash = [0x22u8; ADDRESS_LEN];
        let core = CoreEvent::AnnounceReceived {
            destination_hash,
            identity_hash: None,
            app_data: Vec::new(),
        };
        let ev = convert_core_event(core).expect("AnnounceReceived имеет FFI-зеркало");
        assert!(
            matches!(ev, NodeEvent::AnnounceReceived { .. }),
            "ожидался AnnounceReceived, получено {ev:?}"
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

/// Состояние одного активного запуска node_loop. Хранится в `Mutex<Option<...>>`
/// внутри `NodeApi`: `None` = NotRunning, `Some(...)` = AlreadyRunning.
///
/// `PANIC-IN-BACKGROUND-TASK-IS-SILENT`: прежняя редакция держала здесь ещё
/// два "keep-alive" sender'а (`events_tx`/`receipts_tx`), единственная цель
/// которых была не давать mpsc-каналам закрыться раньше `stop()`. Эффект был
/// побочный и вредный: `node_loop` — единственный держатель ДРУГОГО клона тех
/// же sender'ов (`ctx.events_tx`, см. `finalize_start`), и он дропает свой
/// клон при ЛЮБОМ завершении задачи (`cancel()`, ошибка, паника — unwind
/// дропает стек, включая `ctx`). Второй клон в `RunState` переживал это и
/// держал канал открытым до явного `stop()`, поэтому `recv_event` не
/// получала `None` и не бросала ошибку, пока паникнувший `node_loop` не
/// заметит вызывающий вручную. Проверено: `EventSink` внутри `node_loop`
/// нигде не клонируется (`grep -n "events_tx.clone\|EventSink::new"
/// crates/min-node/src/node.rs` — 0 совпадений), поэтому лишний клон не
/// защищал от преждевременного закрытия ни в одном легитимном сценарии —
/// только маскировал незапрошенный. `join` — единственный способ отличить
/// «канал закрылся, потому что позвали `stop()`» от «`node_loop` умер сам»:
/// см. `NodeApi::event_channel_closed`.
struct RunState {
    cancel: CancellationToken,
    join: JoinHandle<Result<(), std::convert::Infallible>>,
    /// Канал команд → `node_loop`. `send_lxmf` пушит `NodeCommand::SendLxmf`
    /// через `try_send`.
    commands_tx: mpsc::Sender<CoreCommand>,
}

/// SEC-9 состояние device-DEK. Не FFI-тип (внутренний): наружу разница
/// видна как `Ok`/[`FfiError::DekLocked`].
///
/// `FFI-DEK-NONE-CONFLATES-LOCKED-AND-ABSENT`: `Option<Zeroizing<[u8;32]>>`
/// не различал два разных `None` — «DEK никогда не задавали» (legacy
/// plaintext at-rest, законный режим) и «DEK стёрт `lock_dek()`». Оба уходили
/// в `Store::open(path, None)`, то есть в passthrough, и залоченное
/// приложение писало имена/тела в SQLite открытым текстом.
enum DekState {
    /// `NodeApi::new(_, None)` — legacy plaintext at-rest.
    Absent,
    /// Ключ в RAM.
    Unlocked(Zeroizing<[u8; 32]>),
    /// `lock_dek()` сработал; до `unlock_dek()` sealed-доступ закрыт.
    Locked,
}

#[derive(uniffi::Object)]
pub struct NodeApi {
    config_dir: PathBuf,
    /// SEC-1 device-DEK (32B, AES-256). `Some` → identity-файл sealed
    /// at-rest (`min_crypto::at_rest`); `None` → legacy plaintext
    /// (backward-compat). Передаётся caller'ом 1× в [`NodeApi::new`]
    /// (Android: распакованный из Keystore — Slice 3).
    ///
    /// SEC-9: обёрнут в `Mutex<Option<Zeroizing<[u8;32]>>>` для session-
    /// scoped DEK-TTL: `lock_dek()` обнуляет heap-копию (Zeroizing::drop
    /// стирает), `unlock_dek()` восстанавливает. Bundle SEC-4-cleanup #2:
    /// поле было `Option<[u8;32]>` (зануление только в `Drop`); теперь
    /// Zeroizing-managed между lock/unlock циклами.
    ///
    /// `FFI-DEK-NONE-CONFLATES-LOCKED-AND-ABSENT`: тип — [`DekState`], а не
    /// `Option`, потому что `None` сливал «DEK не задан» и «DEK заблокирован»,
    /// а `Store::open(path, None)` на обоих открывал БД в passthrough.
    dek: std::sync::Mutex<DekState>,
    /// Tokio runtime для spawn'а node_loop'а. В `Option` — для
    /// `shutdown_background()` в `Drop`.
    runtime: std::sync::Mutex<Option<Runtime>>,
    /// Состояние активного запуска. `None` = idle.
    state: Mutex<Option<RunState>>,
    /// Receiver канала событий. **Отдельный mutex** от `state` — чтобы
    /// `stop()` не deadlock'ался с висящим `recv_event` (recv держит этот
    /// lock через await, stop работает с `state`, lock'ы не пересекаются).
    events_rx: Mutex<Option<mpsc::Receiver<CoreEvent>>>,
    /// PROD-FFI-DROP-PATHS #2: reliable-полоса (unbounded) для
    /// `SendReceipt`/`BackgroundMessageSpooled` — `recv_event` дренит её
    /// biased-приоритетом перед droppable `events_rx`. Закрывается вместе с
    /// `events_rx` на `stop()` (оба клона sender'а в `RunState` дропаются).
    receipts_rx: Mutex<Option<mpsc::UnboundedReceiver<CoreEvent>>>,
    /// Шаг 6 S3: BLE inbound — Kotlin-радио пушит peer-события и сырые
    /// GATT-чанки. Sender (Clone) ставится `start_ble`, перетирается
    /// следующим `start_ble` (старый converter-task тогда завершается).
    ble_inbound: Mutex<Option<mpsc::Sender<BleInbound>>>,
    /// Шаг 6 S3: BLE outbound — single-consumer (как `events_rx`,
    /// отдельный mutex от `state`: `stop()` не должен deadlock'ить
    /// висящий `recv_ble_outbound`). Канал закрывается сам, когда
    /// `node_loop`-task завершится (handle drop → outbound_tx drop).
    ble_outbound: Mutex<Option<mpsc::Receiver<min_transport::BleOutbound>>>,
    /// PROD-OBS-CRASH Part 2: lifetime-счётчики rx/tx/dropped/spooled. Один
    /// Arc на процесс (NodeApi = app-scoped singleton) ⇒ переживает start/stop;
    /// инъектится в каждый `EventSink` через `with_metrics`, snapshot'ится
    /// методом [`NodeApi::metrics`] для on-device диагностики тихой потери.
    metrics: Arc<Metrics>,
    /// `FFI-CONFIG-ERRORS-SWALLOWED`: чем кончилась ПОСЛЕДНЯЯ загрузка
    /// `config.toml`. `None` — подмены не было (файл разобран, либо его нет,
    /// что законно и означает «все дефолты»). `Some` — узел поднялся на
    /// дефолтах, а настройки пользователя не применены.
    ///
    /// Поле, а не событие: `warn!` в logcat читает разработчик, а не
    /// владелец телефона, и до 2026-09-01 факт подмены наружу не выходил
    /// вовсе. Sync-`Mutex` (не tokio) — пишется из `spawn_blocking`-плеча и
    /// читается синхронным геттером, `await` под lock'ом не берётся.
    config_fallback: std::sync::Mutex<Option<ConfigFallback>>,
    /// META-1: delivery (propagation) node hash handed over by the app, laid
    /// over `config.toml` in [`Self::prepare_node`]. Android keeps the hash
    /// sealed in prefs instead of the plaintext file; `None` = no override,
    /// the file decides (CLI).
    propagation_node_hex: std::sync::Mutex<Option<String>>,
}

/// `FFI-CONFIG-ERRORS-SWALLOWED`: причина, по которой узел работает не на том
/// конфиге, который просил пользователь.
///
/// **Почему не текст одной строкой.** `kind` — машинный различитель
/// ([`NodeApi::config_error_kind`], те же три ветки `ConfigError`), по нему
/// Kotlin выбирает формулировку и подсказку; `detail` — техническая строка
/// от загрузчика для «подробностей».
///
/// **Про секреты.** `detail` — это `Display` самого `ConfigError`, а он
/// намеренно узкий: `read`/`malformed` печатают только путь
/// (`min-node/src/config.rs:805,814`), `unsupported` — путь и
/// [`min_node::config::IfacUnsupported`], который перечисляет сегменты ПО
/// ИМЕНИ и passphrase в себя не берёт (`config.rs:854-856`). Разбор TOML
/// с куском строки живёт в `#[source]` и сюда не попадает.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct ConfigFallback {
    /// `"read"` | `"malformed"` | `"unsupported"`.
    pub kind: String,
    /// Техническая причина от загрузчика (без секретов, см. докблок типа).
    pub detail: String,
    /// Путь к файлу, который не применился.
    pub path: String,
}

/// Дефолт-фильтр logcat-слоя для dev-сборки (`debug_assertions` включены).
/// FT-net bug-1 diagnostics: discovery-логи `min_transport`
/// (`"discovery started"` с ifname/mcast-адресом, `"peer alive"`) нужны в
/// `adb logcat -s min` при 2-device проверке «устройства не видят друг друга».
#[cfg_attr(not(target_os = "android"), allow(dead_code))]
const ANDROID_LOG_FILTER_DEV: &str = "info,min_transport=debug,min_node=debug";

/// Дефолт-фильтр logcat-слоя для release-сборки.
///
/// `FFI-RELEASE-LOGS-TO-LOGCAT`: прежде [`ANDROID_LOG_FILTER_DEV`] ставился
/// безусловно, и релизная сборка сыпала в logcat `source_hash`/`link_id` на
/// уровне `info`. `MinApp.onCreate` обещает «ноль логов в logcat» — обещание
/// держал только Timber (Kotlin), Rust-половина его нарушала. `RUST_LOG`
/// по-прежнему переопределяет (на устройстве не задаётся, в эмуляторе — да).
#[cfg_attr(not(target_os = "android"), allow(dead_code))]
const ANDROID_LOG_FILTER_RELEASE: &str = "off";

/// Какой из двух дефолтов взять. Вынесено в функцию от булева входа, чтобы
/// **обе** ветки проверялись хост-тестом: `cfg!(debug_assertions)` под
/// `cargo test` всегда true, и inline-`if` был бы непроверяем.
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

    /// `FFI-RELEASE-LOGS-TO-LOGCAT`: release-сборка не сажает в logcat ни
    /// одного уровня. Обе ветки проверяются явно — `cfg!(debug_assertions)`
    /// под `cargo test` всегда `true`, поэтому inline-`if` в
    /// `init_android_tracing` был бы непроверяем ни одним хост-тестом.
    #[test]
    fn release_default_filter_is_off() {
        assert_eq!(
            android_log_filter_default(false),
            "off",
            "release-дефолт обязан глушить logcat целиком"
        );
    }

    /// Контроль сцены: dev-ветка НЕ глушится — иначе тест выше проходил бы
    /// на константе, одинаковой для обеих сборок.
    #[test]
    fn dev_default_filter_keeps_discovery_diagnostics() {
        let dev = android_log_filter_default(true);
        assert!(
            dev.contains("min_transport=debug") && dev.contains("min_node=debug"),
            "dev-дефолт потерял discovery-диагностику: {dev}"
        );
        assert_ne!(
            dev,
            android_log_filter_default(false),
            "ветки обязаны различаться"
        );
    }
}

/// FT-net bug-1 diagnostics: один раз направляем `tracing` → Android logcat
/// (tag `min`). Дефолт-фильтр — [`android_log_filter_default`]
/// (release: `off`); переопределяется `RUST_LOG`.
/// minSdk 26 ⇒ `paranoid-android` без `api-30` (базовый `__android_log_write`).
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
        // `try_init` — не паникуем, если subscriber уже стоит (двойной new()).
        let _ = tracing_subscriber::registry().with(layer).try_init();
    });
}

/// На не-android (хост-тесты / `min-cli`) — no-op: CLI ставит свой fmt-subscriber.
#[cfg(not(target_os = "android"))]
fn init_android_tracing() {}

/// PROD-OBS-CRASH Part 2: snapshot lifetime-счётчиков узла для on-device
/// диагностики (канал тихой потери `FT-net4-2/7`). `u64` → Kotlin `ULong`.
#[derive(Debug, Clone, uniffi::Record)]
pub struct NodeMetrics {
    /// Доставленные приложению входящие LXMF (live + drain из spool).
    pub rx_messages: u64,
    /// Исходящие wire-broadcast'ы.
    pub tx_messages: u64,
    /// UI-события, потерянные при переполнении bounded-полосы.
    pub dropped_events: u64,
    /// Входящие, отложенные в spool из-за заблокированного DEK.
    pub spooled_messages: u64,
}

#[uniffi::export(async_runtime = "tokio")]
impl NodeApi {
    #[uniffi::constructor]
    pub fn new(config_dir: String, dek: Option<Vec<u8>>) -> Result<Arc<Self>, FfiError> {
        // FT-net bug-1 diagnostics: один раз направляем tracing → logcat
        // (no-op на не-android). NodeApi — app-scoped singleton ⇒ вызов
        // на старте процесса, до discovery.
        init_android_tracing();
        // DEK приходит из НАШЕГО Android Keystore (Slice 3) — всегда ровно
        // 32B (AES-256). Неверная длина = баг вызывающего → FfiError
        // (паника вместо этого дала бы `InternalException` без названной причины).
        let dek = dek
            .map(|d| {
                <[u8; 32]>::try_from(d.as_slice()).map_err(|_| {
                    FfiError::InvalidArgument("SEC-1 DEK must be exactly 32 bytes (AES-256)".into())
                })
            })
            .transpose()?;
        // Кэп worker'ов на 2 — мобильному устройству избыточный параллелизм
        // не нужен (узел в основном I/O-bound), а в parallel тестах
        // `num_cpus`-default уровня раздул бы общее число worker'ов до
        // сотен и приводил к флэйкам на ожиданиях через `recv_event`.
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
        // `FFI-CONFIG-ERRORS-SWALLOWED`: прочитать конфиг СРАЗУ, а не ждать
        // первого `start_*`. Иначе у экрана нет ответа на «применились ли мои
        // настройки» ровно в тот момент, когда приложение открылось и узел
        // ещё не запущен, — то есть в самом частом. Стоимость — один разбор
        // маленького TOML на процесс; посадку не меняет (значение только
        // запоминается), а каждый `start_*` его потом обновляет.
        let _ = api.load_config();
        Ok(api)
    }

    /// `FFI-CONFIG-ERRORS-SWALLOWED`: применились ли настройки пользователя.
    ///
    /// `None` — применились (или файла нет, что и означает «все дефолты»).
    /// `Some` — узел РАБОТАЕТ, но на дефолтах: `config.toml` не разобрался, и
    /// то, что в нём просили (relay-режим, propagation-нода, IFAC), сейчас
    /// выключено. Молчать об этом нельзя — до 2026-09-01 факт уходил только в
    /// `warn!`, то есть никуда.
    ///
    /// Отдаётся геттером, а не событием: значение переживает start/stop и
    /// читается экраном в любой момент, тогда как событие пришлось бы поймать
    /// ровно в момент старта. Обновляется на каждой загрузке конфига
    /// (`prepare_node` в каждом `start_*`, плюс `ble_power_mode`), поэтому
    /// исправленный пользователем файл плашку снимает.
    ///
    /// Вариант 4 (`Config::resolve_ifac() -> Result`, 6 сайтов → `Transport`)
    /// это НЕ заменяет и не отменяет: он отказывает в точке употребления,
    /// когда узел уже поднялся на дефолтах, а здесь называется причина.
    pub fn config_fallback(&self) -> Option<ConfigFallback> {
        match self.config_fallback.lock() {
            Ok(guard) => guard.clone(),
            // Poison'нутый mutex = сказать нечего, но молчать хуже, чем
            // ошибиться в сторону тревоги: это ровно тот случай, ради
            // которого строка заведена.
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

    /// PROD-OBS-CRASH Part 2: snapshot счётчиков rx/tx/dropped/spooled
    /// (lifetime процесса). Не требует активного node — счётчики на `NodeApi`,
    /// переживают start/stop.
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

    /// Создать identity. SEC-17: `high_security=true` → 256-бит entropy
    /// (24-слов BIP39). `false` = 128-бит default (12-слов, байт-идентично
    /// pre-SEC-17). Curve-bound seeds остаются ≈128-бит — выигрыш в
    /// floor'е backup-плеча arm-M' под Grover (2⁶⁴ → 2¹²⁸).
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
        self.write_identity(&path, &id, force)?;
        // Персист sealed entropy → backup-мнемоника повторно показуема
        // (M4 / IdentityScreen «Показать» / downstream #3). Только при
        // device-DEK: plaintext entropy at-rest недопустим (честно: без
        // DEK мнемоника отдаётся лишь сейчас, повторно не восстановима).
        self.write_sealed_entropy(&name, &phrase, force)?;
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

    /// FT-4: переименовать identity (`old_name` → `new_name`). Имя — первичный
    /// ключ: hashed-стем файла `<hashed_stem(name)>.{identity,seed}` и каталог
    /// стора `<config_dir>/<name>/messages.db` деривятся из имени. Sealed-blob
    /// **name-agnostic** (HKDF-домен — константа `ID_AT_REST_DOMAIN`, имя не в
    /// AAD/KDF) — поэтому это чистый file-level rename, без decrypt/reseal.
    ///
    /// Переносимые артефакты: `.identity` + `.seed` (hashed-стем) + каталог
    /// `<name>/` (messages.db, plaintext-имя; SEC-13 на стор-каталог — carry).
    ///
    /// КОНТРАКТ (caller): не должно быть активного писателя в
    /// `<old_name>/messages.db` — останови node для этой identity до вызова.
    /// На одной ФС rename каталога атомарен и сохраняет inode (открытый fd
    /// node'а следует за переносом), но повторный `open_store(old_name)` после
    /// rename пересоздаст пустой stale-каталог — поэтому после rename активной
    /// identity node перезапускается под новым именем (Android-сторона).
    ///
    /// Ошибки: `InvalidArgument` (плохое имя), `NotFound` (нет `old_name`),
    /// `AlreadyExists` (целевой `.identity`/каталог занят). Частичный сбой
    /// rename'а откатывается best-effort (не транзакция, но без потери данных
    /// на одной ФС).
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
        // Привести legacy `{old}.identity`/`.seed` к hashed-стему, чтобы
        // источник rename совпал с identity_file_path(old).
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
        // 1) identity-файл (presence-marker) — первым.
        std::fs::rename(&old_id, &new_id).map_err(io)?;
        // 2) seed (может отсутствовать у legacy/imported identity).
        if old_seed.exists() {
            if let Err(e) = std::fs::rename(&old_seed, &new_seed) {
                let _ = std::fs::rename(&new_id, &old_id); // rollback (1)
                return Err(FfiError::Io(e.to_string()));
            }
        }
        // 3) messages.db каталог (может отсутствовать, если чат ещё не открыт).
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

    /// Повторно показать backup-мнемонику (identity создана моделью A и
    /// есть device-DEK). Legacy/imported (нет `.seed`) → `NotFound`.
    /// FFI-exported (в `#[uniffi::export]`-impl рядом с identity_load).
    pub fn identity_mnemonic(&self, name: String) -> Result<String, FfiError> {
        let path = self.seed_path(&name)?;
        if !path.exists() {
            return Err(FfiError::NotFound(format!(
                "{name}: no recoverable mnemonic (legacy/imported identity)"
            )));
        }
        // SEC-9: dek_unlocked() — короткий Mutex lock; locked ⇒ DekLocked.
        let dek = self
            .dek_unlocked()?
            .ok_or_else(|| FfiError::Identity("sealed mnemonic, но DEK не предоставлен".into()))?;
        let buf = std::fs::read(&path).map_err(|e| FfiError::Io(e.to_string()))?;
        let entropy_bytes = unseal_file(
            &path,
            &buf,
            &dek,
            MNEMONIC_AT_REST_DOMAIN,
            MNEMONIC_AT_REST_PLACE,
        )?;
        // SEC-17: entropy переменной длины (16 либо 32). entropy_to_phrase
        // принимает slice — выдаёт 12 или 24 слов соответственно.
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

    /// SEC-BLE: получить публичные ключи identity, раздельно (Ed25519 + X25519).
    /// Kotlin BLE peripheral использует эти 64 байта в AUTH_RESPONSE payload
    /// (sig(64) || ed_pub(32) || x25519_pub(32)). Identity подгружается с диска
    /// и распечатывается device-DEK'ом точно так же, как в `identity_load`.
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

    /// ONBOARD-1-NFC: собрать СВОЮ визитку для носителя «из рук в руки».
    ///
    /// В ней всё, чем знакомство и является: адрес, core-ключи, часть А
    /// (адрес становится проверяемым) и часть Б (офлайновый пре-ключ). По
    /// эфиру это едет тремя разными путями и в разное время — часть Б только
    /// от ЖИВОГО пира; у носителя без потолка ёмкости делить нечего.
    ///
    /// `display_name` — непроверяемая UI-метка (как `name=` в контакт-QR),
    /// режется до 64 Б по границе символа. Байты визитки НЕ секретны: это
    /// публичный материал, тот же, что уходит по запросу бандла.
    ///
    /// Узел для вызова не нужен — читаются identity-файл и файл офлайн-слотов.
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

    /// ONBOARD-1-NFC: принять визитку пира — проверить и положить в
    /// `known_destinations` вместе с офлайновым пре-ключом.
    ///
    /// Отказ (`InvalidArgument`) означает «эти байты не визитка ЭТОГО адреса»
    /// и ничего не пишет: и часть А, и часть Б сверяются с адресом ДО записи.
    /// Запись видна живому узлу сразу — `known_destinations` он читает по
    /// требованию, а не кеширует на старте.
    ///
    /// Возвращает адрес пира (48 hex-символов) и его непроверяемую метку.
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

    /// SEC-BLE: подписать BLE-auth challenge собственной Ed25519-частью identity.
    ///
    /// `name` — имя identity (та же, что в `start_ble`). `nonce` — 32-байтовый
    /// challenge, который peer прислал в AUTH_CHALLENGE WRITE. Возвращает
    /// 64-байтовую Ed25519 подпись над bound-payload
    /// `BLE_AUTH_SIG_DOMAIN || own_ed_pub || own_x25519_pub || nonce`
    /// (см. [`ble_auth_sig_payload`]); тот же payload пересоберёт verifier
    /// из [`identity_verify_ble_auth`]. Bind ключей внутрь sig'а закрывает
    /// relay другой identity'и поверх того же канала.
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

    /// `BLE-AUTH-HASH-PQ-MISMATCH`: сверить объявленный пиром адрес с парой
    /// ключей, предъявленной в `AUTH_RESPONSE`.
    ///
    /// **Метод, а не свободная функция рядом с [`identity_verify_ble_auth`],
    /// по необходимости:** сверять адрес можно, только зная ML-DSA-ключ пира,
    /// а он живёт в store'е — вместе с DEK'ом и именем identity.
    ///
    /// Правило то же, что на слое визиток (`handle_incoming_announce`), и это
    /// не совпадение, а решение: делать BLE строже визиток нечем помочь —
    /// атакующему для той же записи в path-table достаточно прислать визитку,
    /// BLE ему не нужен. Знаем PQ-bound identity адреса ⇒ считаем
    /// `SHA-256(x‖ed‖mldsa)[:ADDRESS_LEN]` от ПРЕДЪЯВЛЕННОЙ пары и требуем
    /// совпадения. Не знаем ⇒ [`BleIdentityBinding::UnknownPeer`], пир идёт
    /// дальше непроверенным, личность закроет бандл (A4).
    ///
    /// Адрес считается через `PublicIdentity::hash()`, а не своей `sha2`-цепочкой:
    /// вторая копия уравнения адреса — это то, как `BLE-AUTH-HASH-PQ-MISMATCH`
    /// и возник (Kotlin считал `SHA256(x‖ed)`, класс A1).
    ///
    /// Подпись здесь НЕ проверяется — это шаг [`identity_verify_ble_auth`], и он
    /// обязателен: без него сверка говорит лишь «адрес и ключи из одного
    /// комплекта», но не «пир этими ключами владеет».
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
        // `bound_identity_on_disk` уже отфильтровала по `is_pq_bound`, так что
        // ветка недостижима. Но паниковать в FFI на инварианте чужого крейта
        // нельзя, а «нет ключа» честно читается как «сверять не с чем».
        let Some(mldsa) = known.mldsa_public() else {
            return Ok(BleIdentityBinding::UnknownPeer);
        };

        let core = min_identity::join_core_public(&xk, &ed);
        // Разбор пары может не пройти (не-canonical точка) — это тоже подмена,
        // а не «сверять не с чем»: адрес-то объявлен известный.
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

    /// Создать новый roster (owner = текущая identity). Возвращает hex id
    /// и invite-blob (caller → QR / share-button). `name` записывается
    /// sealed под Tier-2 DEK (если задан).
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

    /// Принять invite (subscribe-side): валидирует sig владельца, сохраняет
    /// roster локально как `my_role=member` и `ONBOARD-3` — просит владельца
    /// завести себя членом, вернув ему подпись из того же invite'а.
    ///
    /// Без второй половины вступление одностороннее: фан-аут постов владелец
    /// строит по `roster_list_members` СВОЕЙ базы, где вступившего по ссылке
    /// нет, — канал виден, постов нет.
    ///
    /// Просьба — best-effort: узел может быть не поднят, а roster у себя мы
    /// уже записали, и терять запись из-за этого нельзя. Отказ уходит в лог,
    /// вступление остаётся `Ok`.
    ///
    /// PROD-ASYNC-BLOCKING-IO (C4): SQLite open/migrate + два запроса —
    /// синхронный FS прямо на tokio-воркере; уводим на blocking-пул тем же
    /// паттерном, что `roster_post`.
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
                "ONBOARD-3: join-request владельцу не поставлен в очередь \
                 (roster записан локально; владелец узнает при следующем вступлении)",
            );
        }
        Ok(info)
    }

    /// Все roster'ы текущей identity (owned + joined), DESC по `joined_at_ms`.
    pub fn roster_list(&self, identity: String) -> Result<Vec<RosterInfo>, FfiError> {
        let store = self.open_store(&identity)?;
        let rows = store
            .roster_list()
            .map_err(|e| FfiError::Store(e.to_string()))?;
        rows.iter().map(row_to_info).collect()
    }

    /// Члены roster'а; владельцу нужен для fan-out (C-S1), member'у — для UI.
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

    /// Добавить участника (owner/admin only — permission проверяет UI;
    /// сам Rust не знает кто сейчас юзер). Дубликат `(roster, member)`
    /// silently ignored (idempotent через INSERT OR IGNORE).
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

    /// Снять участника.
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

    /// Удалить roster (каскадно снимает member'ов). Owner-driven: для канала =
    /// «закрыть»; для группы UI должен сначала уведомить members.
    pub fn roster_delete(&self, identity: String, roster_id_hex: String) -> Result<(), FfiError> {
        let rid = parse_roster_id_hex(&roster_id_hex)?;
        let store = self.open_store(&identity)?;
        store
            .roster_delete(&rid)
            .map_err(|e| FfiError::Store(e.to_string()))?;
        Ok(())
    }

    /// MSGR-CHANNEL C-S1: запостить в roster от имени owner'а. Fan-out:
    /// по одному LXMF на каждого member'а ≠ owner; каждая копия несёт
    /// `fields[0xFD]["min:channel"]=roster_id_hex` (C-S2 на приёмнике
    /// валидирует sender == owner и эмитит `ChannelPostReceived`).
    ///
    /// Постит любой участник (group); owner-only канал снят.
    ///
    /// Возвращает [`RosterPostOutcome`]: `send_ids` (по одному на отправку,
    /// corr. с `SendReceipt`) + `skipped_members` (HUNT-C5: `member_identity_hex`
    /// тех, кому fan-out не поставился из-за Full-буфера — UI показывает «кому
    /// не доставлено»). Empty roster ⇒ оба пустые. Тотальный Full ⇒ `Err`.
    pub async fn roster_post(
        &self,
        identity: String,
        roster_id_hex: String,
        content: String,
    ) -> Result<RosterPostOutcome, FfiError> {
        let rid = parse_roster_id_hex(&roster_id_hex)?;
        // PROD-ASYNC-BLOCKING-IO (C4): identity-decrypt (argon2/AES-класс) +
        // SQLite open/migrate + roster_get — синхронный FS/SQLite прямо на
        // tokio-воркере голодал бы второй воркер (node_loop) на холодном
        // вызове. Уводим на blocking-пул тем же паттерном, что `prepare_node`:
        // owned id_path/store_path/dek → 'static-замыкание, возвращаем готовые
        // (PrivateIdentity, Store, RosterRow), затем `.await`.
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
            // Раздавать некому (roster из одного владельца) — до узла ветка не
            // доходит, и это не отказ.
            return Ok(RosterPostOutcome {
                send_ids: Vec::new(),
                skipped_members: Vec::new(),
            });
        }
        let mut send_ids = Vec::new();
        // HUNT-C5: `member_identity_hex` участников, которым fan-out не поставился
        // (Full-буфер). Наполняется только на owner-пути; отдаётся в UI.
        let mut skipped_members: Vec<String> = Vec::new();
        let guard = self.state.lock().await;
        let state = guard.as_ref().ok_or(FfiError::NotRunning)?;
        let total = copies.len();
        for (idx, copy) in copies.into_iter().enumerate() {
            // C5: НЕ рвём fan-out на первой `Full`. Ранний `?` бросал бы
            // первую `Full` наружу, теряя уже-накопленные send_id'ы →
            // caller видит «пост не отправлен» → ретрай → повторный фанаут
            // ВСЕМ → дубли у members, которым уже поставилось. Full →
            // warn + skip (не теряя доставленных); Closed → NotRunning
            // (узел лёг — жёсткий выход, дальнейший fan-out бессмыслен).
            match state.commands_tx.try_send(copy.cmd) {
                Ok(()) => send_ids.push(copy.send_id),
                Err(mpsc::error::TrySendError::Closed(_)) => {
                    return Err(FfiError::NotRunning);
                }
                Err(mpsc::error::TrySendError::Full(_)) => {
                    // dest_hash (не identity-pubkey): UI резолвит имя через
                    // contact-store по dest_hash.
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
        // C5: тотальный провал (НИ один member не поставился) →
        // `Transport`-ошибка, чтобы caller знал (узел перегружен, повтор
        // позже). Частичный успех → `Ok(outcome)`: UI видит доставленные И
        // `skipped_members` (HUNT-C5-residual: «кому не доставлено»), НЕ
        // провоцируя полный ретрай-фанаут (дубли доставленным).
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

    /// R-S4: history-load постов roster'а. Sender-verified строки из
    /// `roster_posts` (sealed `content`); UI вызывает на mount экрана
    /// RosterViewScreen чтобы переживать рестарт.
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

    /// A-S4-group-wire S3 (D4): owner блокирует автора в канале (per-roster
    /// модерация). `author_ed25519_hex` = 64-hex Ed25519 verifying-key
    /// (rel_from в roster-view). node применит block-check при re-fan-out —
    /// заблокированный автор больше не ретранслируется членам. Idempotent.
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

    /// A-S4-group-wire S3: снять блок автора (idempotent — снятие
    /// несуществующего блока не ошибка).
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

    /// A-S4-group-wire S3: список заблокированных авторов (64-hex Ed25519),
    /// новые сверху — для UI-модерации канала.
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

    /// Сгенерировать свежий invite-blob для уже-owned roster'а (для повторной
    /// раздачи). Требует, чтобы текущая identity была owner'ом — иначе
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

    /// Единица 12 («Избранное»): сохранить заметку себе. Строка ложится в
    /// `outbox` со статусом `local` и адресом СВОЕЙ же LXMF-доставки, поэтому
    /// «Избранное» — обычный 1:1-чат для `history`/`search_messages`, а не
    /// четвёртая сущность ленты и не новая таблица.
    ///
    /// Путь store-direct, как `history`: **node loop не нужен**. Это не
    /// удобство, а требование — заметка обязана сохраняться на выключенном
    /// транспорте, иначе она унаследует `SEND-WITHOUT-TRANSPORT-NOT-PERSISTED`
    /// (без единого включённого транспорта узел не стартует, и запись через
    /// `dispatch_command` не доходит до БД вовсе).
    ///
    /// Возвращает `send_id` заметки — по нему её потом удаляет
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

    /// Единица 12: удалить заметку по `send_id`. `false` = такой заметки нет
    /// (в том числе если `send_id` указывает на настоящее сообщение — гейт
    /// `status = 'local'` стоит в самом DELETE, а не здесь).
    pub fn saved_delete(&self, identity: String, send_id: String) -> Result<bool, FfiError> {
        let store_path = self.store_path(&identity)?;
        let store = min_store::Store::open(&store_path, self.dek_unlocked()?)
            .map_err(|e| FfiError::Store(e.to_string()))?;
        store
            .outbox_delete_local(&send_id)
            .map_err(|e| FfiError::Store(e.to_string()))
    }

    /// Единица 12: адрес чата «Избранное» = собственный LXMF-адрес доставки.
    /// Тот же самый, что отдаёт `identity_load().destination_hash_hex`, — и
    /// это заморожено тестом: разъедься они, заметки уехали бы в чат, которого
    /// нет на экране.
    pub fn saved_chat_hash(&self, identity: String) -> Result<String, FfiError> {
        Ok(hex::encode(self.saved_dest_hash(&identity)?))
    }

    /// `ONBOARD-PQ-BOUND-NOT-IN-UI`: PQ-связанность одного пира.
    ///
    /// Read-only путь: живой узел НЕ нужен, ответ целиком лежит в
    /// `known_destinations` (`KnownDest::is_pq_bound` различает
    /// `HYBRID_PUBLIC_LEN` от `CORE_PUBLIC_LEN`), а третье состояние даёт
    /// отсутствие строки. Синхронный — это чтение store, а не команда узлу.
    pub fn pq_binding(
        &self,
        identity: String,
        peer_hash_hex: String,
    ) -> Result<PqBinding, FfiError> {
        let peer_hash = parse_dest_hash(&peer_hash_hex)?;
        let store = self.open_store(&identity)?;
        binding_of(&store, peer_hash).map_err(|e| FfiError::Store(e.to_string()))
    }

    /// Пакетный вариант [`Self::pq_binding`] для списка контактов: один
    /// переход через FFI и ОДНО открытие store'а на весь список вместо
    /// открытия на строку.
    ///
    /// **Порядок ответа соответствует порядку входа, длина совпадает.**
    /// Неизвестный пир даёт [`PqBinding::Unknown`], а не пропуск: пропуск
    /// сдвинул бы индексы, и UI молча приписал бы состояние соседней строке.
    ///
    /// Битый hex — это ошибка ВЫЗЫВАЮЩЕГО, а не «неизвестный пир», поэтому
    /// метод отказывает целиком, а не подменяет его на `Unknown`: подмена
    /// спрятала бы опечатку в коде UI под видом легитимного состояния.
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

    /// Перестроить историю чатов из on-device `messages.db`. Node loop НЕ
    /// обязан работать — read-only путь, открывает Store напрямую. `limit` —
    /// кап на каждую таблицу (inbox/outbox) отдельно. Возвращает плоский
    /// список, отсортированный по `timestamp_ms` ASC; Android группирует по
    /// `peer_hash_hex`. Пустой/несуществующий store → `Ok(vec![])`.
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
                // PROD-ANDROID-ATTACH-RAM: только метаданные+размер; байты
                // грузятся лениво через attachment_for (lite-list без blob).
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
            // outbox_list уже фильтрует content IS NOT NULL.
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
                // PROD-ANDROID-ATTACH-RAM: только метаданные+размер; байты
                // грузятся лениво через attachment_for (lite-list без blob).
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

    /// MSGR-SEARCH: глобальный подстроковый (case-insensitive) поиск по телам
    /// сообщений всех 1:1-чатов. Read-only путь как `history()` — открывает
    /// Store напрямую, node loop не нужен. Decode-on-query над Tier-2 sealed
    /// (расшифровка в момент запроса). `limit` — максимум совпадений; пустой
    /// запрос → `Ok(vec![])`. Возвращает свежие-первыми. На locked-Store
    /// (`SEC-9`) вернёт `FfiError::Store` (поиск честно отклонён, без plaintext).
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

    /// Единица 13: тот же поиск, но ВНУТРИ одного чата. Сужение делает Store
    /// (до отсечения по `limit`) — фильтровать глобальную выдачу на стороне
    /// UI нельзя: `limit` режет её по времени поверх всех чатов, и совпадение
    /// нужного чата пропадает, стоит соседнему чату набрать `limit` свежих
    /// (замер `arm_before_narrowing_outside_loses_the_chat` в min-store).
    /// `peer_hash_hex` — тот же ключ чата, что у `history()`.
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

    /// PROD-ANDROID-ATTACH-RAM: лениво загрузить байты вложения ОДНОЙ строки
    /// истории по `(peer_hash_hex, mine, lxmf_ts_f64)`. `mine=true` → outbox,
    /// иначе inbox (резолвер `(dest/from_hash, lxmf_timestamp_f64)` — тот же,
    /// что у edit/react). `Ok(None)` если строки нет (pre-v17 / NULL lxmf_ts).
    /// UI зовёт это off-Main при рендере картинки/▶voice (PROD-ANDROID-CONC).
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

    /// F5-group-history-ffi: история application-сообщений группы из
    /// on-device `messages.db` (mirror [`Self::history`] для 1:1 чатов). Node
    /// loop НЕ обязан работать — read-only путь. Возвращает строки
    /// отсортированные по `ts_ms` ASC (incoming + outgoing вперемешку в
    /// порядке появления). Пустой/несуществующий store → `Ok(vec![])`.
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

    /// Запустить TCP-listener-узел. `addr` — `host:port`, `port=0` = ephemeral.
    /// Возвращает фактический local address (важно при `:0` для тестов).
    pub async fn start_listen(
        &self,
        identity: String,
        addr: String,
        aspect: String,
    ) -> Result<String, FfiError> {
        // Держим guard через всё тело — без этого TOCTOU между check и spawn.
        let mut guard = self.state.lock().await;
        if guard.is_some() {
            return Err(FfiError::AlreadyRunning);
        }

        // PROD-ASYNC-BLOCKING-IO: blocking read_identity+Store::open+load_config
        // вынесены в spawn_blocking (воркер не голодает; guard цел = TOCTOU).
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

    /// Запустить TCP-client-узел: подключиться к удалённому listener'у persistent.
    /// `peer_addr` — `host:port` известного сервера. Возвращает фактический
    /// peer-адрес (после DNS-resolve, важно для тестов с loopback `:0`).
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
        // вынесены в spawn_blocking (воркер не голодает; guard цел = TOCTOU).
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

    /// Шаг 6 S3: запустить узел поверх BLE-транспорта. BLE-радио живёт
    /// на Kotlin-стороне — Rust сокеты не открывает.
    /// Транспорт = [`start_ble_transport`].
    ///
    /// Kotlin после `start_ble`: advertise свой identity (возврат
    /// `ble://<hex>`, ADDRESS_LEN байт), на connect → [`Self::ble_peer_connected`], сырые
    /// GATT-нотификации → [`Self::ingest_ble_chunk`], а исходящие тянет
    /// long-poll'ом [`Self::recv_ble_outbound`] и пишет через GATT.
    pub async fn start_ble(&self, identity: String, aspect: String) -> Result<String, FfiError> {
        let mut guard = self.state.lock().await;
        if guard.is_some() {
            return Err(FfiError::AlreadyRunning);
        }

        // PROD-ASYNC-BLOCKING-IO: blocking prep вынесен в spawn_blocking.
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

    /// ANDROID-TCP-CLIENT (additive): запустить узел с ПРОИЗВОЛЬНОЙ комбинацией
    /// транспортов в ОДНОМ `node_loop` — TCP-client `и` Wi-Fi(AutoInterface) `и`
    /// BLE одновременно (`MultiTransport[Iface::Client?, Iface::Auto?, Iface::Ble?]`).
    /// Снимает взаимоисключение TCP↔Wi-Fi/BLE: подключение к фикс-узлу больше не
    /// гасит локальный mesh — пакет с любого iface релеится на остальные (G9
    /// anti-loop).
    ///
    /// Обобщает [`start_client`]/[`start_ble`]:
    /// `tcp_peers`/`wifi`/`ble` независимы. `wifi=true` требует `device` (имя
    /// интерфейса). Fallible-половины (TCP connect, Wi-Fi link-local) стартуют
    /// ДО инфаллибельной BLE — ошибка не оставляет полузапущенный node_loop.
    /// Пустая комбинация (всё false, ни одного живого сервера) = `InvalidArgument` (off-
    /// ветку Kotlin не зовёт FFI вовсе). Возврат `ble://<hex>` (ADDRESS_LEN байт):
    /// Kotlin `spawnBleRadio` использует его лишь когда `ble`.
    ///
    /// Серверов несколько, все работают параллельно; как каждый
    /// подключается и почему недоступный не роняет старт — [`connect_tcp_peer`].
    ///
    /// NET-RENDEZVOUS item 3: [`TcpPeer::expect_id_hex`] — `id=` из ссылки `min://node?…`
    /// (Kotlin `NodeUri.id`), если она была дана. Fail-closed, тот же
    /// механизм, что `min-cli run --expect-id`
    /// (`resolve_via_path_request_with_retries`, [`min_node::pathfinder`]):
    /// адрес сверяется с частью А PQ-бандла по Link'у (TASK-207), так что
    /// подменивший IP MITM без приватных ключей адрес не подделает.
    ///
    /// Точка зацепа: `Iface::Client` заворачивает [`TcpClientHandle`] (соединение с
    /// фоновым handler-task'ом внутри), а не `TcpAnnounceClient` — тем
    /// `resolve_via_path_request_with_retries` управлять не может (нужен
    /// `&mut TcpAnnounceClient` с прямым `send`/`recv`). Поэтому проверка идёт
    /// ОТДЕЛЬНЫМ короткоживущим `TcpAnnounceClient`-пробником ДО
    /// `connect_supervised`: не подтвердились за [`NODE_ID_VERIFY_TIMEOUT`] —
    /// пробник закрывается, `connect_supervised` не зовётся вовсе, и ошибка
    /// возвращается раньше [`Self::finalize_start`] — тем же путём, что уже
    /// используют fallible-половины TCP/Wi-Fi (см. выше): полузапущенного
    /// `node_loop` не остаётся.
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

        // PROD-ASYNC-BLOCKING-IO: blocking prep вынесен в spawn_blocking.
        let (me, store, config) = self.prepare_node(&identity).await?;
        let aspect_refs: Vec<&str> = vec![aspect.as_str()];
        let my_lxmf_dest = Destination::single_input(&me.public(), LXMF_APP, &aspect_refs)
            .map_err(|e| FfiError::Identity(e.to_string()))?;
        let own_id_hex = hex::encode(me.public().hash());

        // Собираем iface'ы условно. Порядок: fallible (TCP connect, Wi-Fi
        // link-local) ДО инфаллибельного BLE — ранний Err не плодит висячий port.
        let mut ifaces: Vec<Iface> = Vec::new();

        for peer in &tcp_peers {
            if let Some(client) = connect_tcp_peer(peer, &config).await? {
                ifaces.push(Iface::Client(client));
            }
        }

        if wifi {
            let device = device.as_deref().ok_or_else(|| {
                FfiError::InvalidArgument("start_combined: wifi=true требует device".into())
            })?;
            let (own_addr, ifindex) = find_link_local(device)
                .map_err(|e| FfiError::Transport(format!("link-local on {device}: {e}")))?;
            // `AUTOIFACE-GROUP-ID-NOT-CONFIGURABLE`: группа из `[auto_iface]`.
            let cfg = discovery_config_for(
                &config.auto_iface_group_id(),
                device.to_string(),
                ifindex,
                own_addr,
            );
            let ifac = config
                .resolve_ifac()
                .map_err(|e| FfiError::Transport(format!("IFAC: {e}")))?;
            // `IFACE-AUTO-SINGLE-INTERFACE-ONLY`: `start_auto_interface` берёт
            // `Vec<DiscoveryConfig>`, но `device` здесь ВСЕГДА явный (см. guard
            // выше) — авто-детект всех пригодных, в отличие от `run_auto`
            // (min-cli), в этот путь не входит: FFI-вызывающий (Android UI)
            // сам называет интерфейс, и один явный `cfg` остаётся одним.
            let handle = start_auto_interface(vec![cfg], ifac)
                .map_err(|e| FfiError::Transport(format!("start_auto_interface: {e}")))?;
            ifaces.push(Iface::Auto(handle));
        }

        // BLE (инфаллибельно) — последним, чтобы port создавался только при успехе.
        let ble_port = if ble {
            let (handle, port) = start_ble_transport();
            ifaces.push(Iface::Ble(handle));
            Some(port)
        } else {
            None
        };

        if ifaces.is_empty() {
            return Err(FfiError::InvalidArgument(
                "start_combined: не выбран ни один транспорт".into(),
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

    /// Шаг 6 S5 (D7): BLE battery-профиль из конфига
    /// (`[ble] power_mode`, default `balanced`). Kotlin
    /// `BleRadioManager` мапит в Scan/AdvertiseSettings-режимы.
    /// Sync — чистое чтение конфига, без node-state.
    pub fn ble_power_mode(&self) -> String {
        self.load_config().ble.power_mode.as_str().to_string()
    }

    /// Запросить остановку. Если узел не запущен — `NotRunning`. Дожидается
    /// завершения task'а через `JoinHandle`. Дроп `RunState` закрывает
    /// broadcast-канал — все `recv_event` получат `None`.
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

    /// Long-poll события из канала. `Ok(None)` — узел не запущен (канал ещё
    /// не открыт) либо был штатно остановлен через `stop()`. `Err` —
    /// `node_loop` завершился САМ, до `stop()` (паника или внутренняя
    /// ошибка) — `PANIC-IN-BACKGROUND-TASK-IS-SILENT`. Kotlin Flow дёргает
    /// в цикле; `Err` здесь — единственный сигнал вызывающему, что узел умер
    /// незапрошенно (без него `Ok(None)` неотличим от «пока нет событий»).
    ///
    /// **Single-consumer контракт.** Внутри держит lock на receiver через
    /// `Mutex` — два одновременных `recv_event()` приведут ко взаимной
    /// блокировке (второй call ждёт первый). Caller обязан гарантировать
    /// единственного слушателя (один Kotlin Flow). Для fan-out — multicast'ить
    /// уже на Kotlin стороне (`SharedFlow`).
    ///
    /// Lock на `events_rx`/`receipts_rx` держится всё время вызова; на
    /// `state` берётся лишь `try_lock` внутри [`Self::event_channel_closed`]
    /// — не блокирующе, поэтому висящий `recv_event` не deadlock'ит `stop()`.
    pub async fn recv_event(&self) -> Result<Option<NodeEvent>, FfiError> {
        let mut eguard = self.events_rx.lock().await;
        let mut rguard = self.receipts_rx.lock().await;
        let (erx, rrx) = match (eguard.as_mut(), rguard.as_mut()) {
            (Some(e), Some(r)) => (e, r),
            _ => return Ok(None),
        };
        // PROD-FFI-DROP-PATHS #2: дренируем две полосы. `biased` отдаёт
        // приоритет reliable receipts-полосе (статусы доставки/spool не
        // отстают за всплеском droppable событий). Обе полосы закрываются
        // синхронно — `node_loop` держит единственный клон каждого sender'а
        // (`finalize_start`) и дропает оба клона вместе при своём
        // завершении, любом. Loop: пропускаем `None`'ы из
        // `convert_core_event` (core-event без FFI-mirror'а, напр.
        // `SessionDesyncDetected`). Cancel-safety: `recv` cancel-safe;
        // select! не теряет сообщение.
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

    /// Оба mpsc-канала событий закрылись (0 sender'ов). Различает, ПОЧЕМУ:
    /// `stop()` синхронно забирает `RunState` (`state.take()`) ДО
    /// `cancel()`/`join`, поэтому к моменту, когда её собственный дроп
    /// `RunState` и последующий выход `node_loop` закроют канал, `self.state`
    /// уже `None`. Если же в момент закрытия `self.state` всё ещё держит
    /// `RunState` — значит `stop()` никто не звал, и `node_loop` закрыл
    /// канал сам: паника (unwind дропает `ctx`) либо возврат `Err` изнутри
    /// цикла. `PANIC-IN-BACKGROUND-TASK-IS-SILENT`: раньше оба случая
    /// давали неотличимый `None`.
    ///
    /// `try_lock`, не `lock().await`: если `stop()` прямо сейчас держит
    /// `state`, закрытие — её работа, ждать нечего.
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

    /// Постановить LXMF-сообщение в очередь отправки. Возвращает `send_id`
    /// (либо `send_id_hint`, если он задан; иначе сгенерированный).
    ///
    /// Метод **не блокирует** — всю доставку (path-lookup, build, transport)
    /// выполняет `node_loop`. Caller следит за прогрессом через `recv_event` —
    /// `NodeEvent::SendReceipt { send_id, status }` придёт в порядке
    /// `Queued → Sending → Delivered{Packet} → Delivered{Lxmf}` или `Failed`.
    ///
    /// Phase 3a known limit: если `recipient_hash` неизвестен PathTable —
    /// сразу `Failed { reason: "NoPath" }` (pathfinder в Phase 3b).
    #[allow(clippy::too_many_arguments)]
    pub async fn send_lxmf(
        &self,
        send_id_hint: Option<String>,
        recipient_hash_hex: String,
        title: String,
        content: String,
        ttl_secs: Option<u32>,
        reply_quote: Option<String>,
        // MSGR-ATTACH R4b: image (`name`=тип png/jpg/webp); files
        // (`name`=имя). Малое → opportunistic; большое → честный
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

    /// `SEND-WITHOUT-TRANSPORT-NOT-PERSISTED`: положить сообщение в очередь
    /// «ждёт транспорта» — когда [`Self::send_lxmf`] отказал `NotRunning`.
    ///
    /// Пока не включён ни один транспорт, `node_loop` не запускается вовсе
    /// (Android: `MinService.applyTransport`, ветка «else off»), и командный
    /// путь отдаёт `NotRunning` ДО любой записи в БД. Раньше на этом
    /// написанное пользователем заканчивалось: в `messages.db` не появлялось
    /// ничего, и перезапуск приложения стирал сообщение начисто — при том что
    /// интерфейс обещал «уйдёт позже».
    ///
    /// Путь store-direct, как у [`Self::saved_add`] и [`Self::history`]: узел
    /// не нужен и не может быть нужен — его нет. Строка встаёт статусом
    /// `awaiting_transport`, её не видит ни один двигатель очереди, а на
    /// ближайшем старте узла startup-drain прогоняет её через обычный
    /// send-путь под ТЕМ ЖЕ `send_id` (пузырь в UI не раздваивается).
    ///
    /// Собирать здесь LXMF-кадр нельзя, и это не экономия: кадр требует
    /// публичного ключа адресата и живого пути, а путь живёт в узле, которого
    /// нет. Поэтому `payload` пуст, а всё нужное для сборки (текст, заголовок,
    /// TTL, цитата, вложение) лежит в своих колонках.
    ///
    /// Возвращает `send_id` — тот же, что вернул бы `send_lxmf`.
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
        // Как на send-пути узла: персистится ПЕРВЫЙ файл (UX — одно вложение
        // за раз), картинка отдельной парой колонок.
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
                // Тот же расчёт, что у `min_node::ttl_deadline`: TTL считается
                // от момента написания, а не от момента отправки — иначе
                // сообщение, пролежавшее в очереди неделю, получило бы у
                // адресата свежий срок жизни.
                expires_at_ms: ttl_secs.map(|s| now_ms + (s as i64) * 1000),
                reply_quote: quote_bytes.as_deref(),
                // Wire-timestamp появится, когда кадр реально соберут.
                lxmf_timestamp_f64: None,
                image_bytes: image.as_ref().map(|a| a.bytes.as_slice()),
                image_type: image.as_ref().map(|a| a.name.as_str()),
                file_name: first_file.map(|f| f.name.as_bytes()),
                file_bytes: first_file.map(|f| f.bytes.as_slice()),
            })
            .map_err(|e| FfiError::Store(e.to_string()))?;
        Ok(send_id)
    }

    /// `GROUP-CHANNEL-SEND-WITHOUT-TRANSPORT-LOST`: положить сообщение
    /// MLS-группы в очередь «ждёт транспорта» — когда
    /// [`Self::send_group_message`] отказал `NotRunning`.
    ///
    /// Та же сцена, что у [`Self::queue_lxmf_offline`], и тот же store-direct
    /// путь: узла нет, командный путь отказывает ДО любой записи в БД.
    /// Отличается только дом ждущей строки. У 1-1 это `outbox`, у группы —
    /// `group_inbox`, то есть история той самой группы: у группового поста нет
    /// одного адресата, а `outbox.dest_hash` объявлен `NOT NULL`, и подставить
    /// туда чей-нибудь адрес значило бы показать пост в ленте 1-1 с этим
    /// человеком. Решение автора 2026-09-03.
    ///
    /// Сообщение сразу видно в истории группы с пометкой `pending` — пузырь
    /// стоит там, где его написали, и не врёт про доставку.
    ///
    /// Возвращает `send_id` — тот же, что вернул бы `send_group_message`, и
    /// именно под ним startup-drain отдаст сообщение узлу.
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
        // Тот же отправитель, что проставит узел после реальной отправки
        // (`my_lxmf_dest_hash(me)`), — иначе строка до и после разбора
        // выглядела бы пришедшей от разных людей.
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

    /// `GROUP-CHANNEL-SEND-WITHOUT-TRANSPORT-LOST`: положить пост в канал или
    /// roster-группу в очередь «ждёт транспорта» — когда [`Self::roster_post`]
    /// отказал `NotRunning`.
    ///
    /// Дом ждущей строки — `roster_posts`, лента этого самого канала: причина
    /// та же, что у [`Self::queue_group_message_offline`], и здесь она даже
    /// жёстче — у поста владельца адресатов столько же, сколько участников.
    ///
    /// Возвращает идентификатор ЖДУЩЕЙ СТРОКИ, а не будущей отправки. Разослан
    /// пост будет по копии на участника, у каждой свой `send_id`, и знать их
    /// заранее нельзя: состав участников на момент возврата сети может быть
    /// уже другим.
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
                // Тот же источник времени, что и `received_at_ms`: у ленты
                // сортировка по wire-ts, и разъехавшиеся часы поставили бы
                // собственный пост не туда, куда его положил пользователь.
                now_ms as f64 / 1000.0,
                now_ms,
                &send_id,
            )
            .map_err(|e| FfiError::Store(e.to_string()))?;
        Ok(send_id)
    }

    /// MSGR-EDITDEL B4: запросить edit нашего outbox-row + отправить
    /// meta-msg peer'у. `target_ts_f64` идентифицирует строку (то же
    /// что `HistoryItem.lxmf_timestamp_f64`). Recipient apply'ит к
    /// своему inbox через B3 dispatcher. Возврат — send_id (для
    /// корреляции с SendReceipt).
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

    /// MSGR-EDITDEL B4: delete нашего outbox-row + meta-msg peer'у.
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

    /// A-S4d: инициировать PQXDH→MLS secure session к пиру (HIT-only).
    /// Kotlin вызывает по тапу на Shield-индикатор chat-header'а.
    /// Idempotent: уже Established / Pending = no-op в core. Завершение
    /// придёт через `NodeEvent::SecureSessionEstablished/Failed`.
    pub async fn establish_secure_session(&self, dest_hash_hex: String) -> Result<(), FfiError> {
        let dest_hash = parse_dest_hash(&dest_hash_hex)?;
        self.dispatch_command(CoreCommand::EstablishSecureSession { dest_hash })
            .await
    }

    /// FT-1: bootstrap identity-обмена при добавлении контакта через QR.
    /// QR несёт только dest_hash (без pub-ключа), поэтому core делает
    /// immediate self-announce (peer выучит наш pub-key → сможет
    /// верифицировать наши входящие) + PathRequest на `dest_hash` (мы
    /// выучим path/identity peer'а — он ответит self-announce'ом). Без
    /// этого первое сообщение QR-контакту парк'ится в MISS до следующего
    /// периодического announce-тика. Kotlin вызывает в `onConfirm`
    /// NewChatDialog после QR-скана. Idempotent; light-weight (НЕ Link).
    pub async fn resolve_contact(&self, dest_hash_hex: String) -> Result<(), FfiError> {
        let dest_hash = parse_dest_hash(&dest_hash_hex)?;
        self.dispatch_command(CoreCommand::ResolveContact { dest_hash })
            .await
    }

    /// Contact-delete S3: hard-wipe всех per-peer-1:1 состояний по
    /// `peer_hash_hex` (16B dest_hash в hex). Чистит inbox/outbox/
    /// known_destinations (Store) + in-memory `path_table` + running
    /// `ratchet_registry`. **Не трогает** `mls_state` (отдельный
    /// `reset_ratchet`) и `nonce_journal` (global replay protection).
    /// Idempotent. Android `ContactStore` (alias/QR/verified) чистится
    /// caller'ом (Kotlin) — здесь только Rust-state.
    pub async fn forget_contact(&self, peer_hash_hex: String) -> Result<(), FfiError> {
        let peer_hash = parse_dest_hash(&peer_hash_hex)?;
        self.dispatch_command(CoreCommand::ForgetContact { peer_hash })
            .await
    }

    /// A-S1 S4a: сбросить persisted MLS-state для пира — удаляет строку
    /// `mls_state` по `peer_credential_pk_hex` (= тот же hex что пришёл в
    /// `NodeEvent::SessionDesyncDetected`). Idempotent: silent ok если
    /// строки уже нет. **Не инициирует** новый handshake автоматически;
    /// UI должен отдельно вызвать `establish_secure_session(dest_hash)`
    /// если нужен fresh BUNDLE_REQUEST.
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

    /// MSGR-READ: high-level helper для UI «пользователь открыл чат с
    /// peer'ом». Достаёт cursor (MAX lxmf_timestamp_f64 из inbox по
    /// peer'у) и шлёт read-receipt. Inbox пуст ⇒ no-op (нечего «читать»).
    /// Скрывает cursor-механику от Kotlin (UI просто говорит «открыл чат»).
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
            return Ok(()); // пустой inbox от peer'а — нечего acknowledge'ить
        };
        self.dispatch_command(CoreCommand::SendReadReceipt {
            peer_hash,
            read_to_f64,
        })
        .await
    }

    /// MSGR-REACT: отправить emoji-реакцию на сообщение peer'а или
    /// своё собственное (self-react). `target_ts_f64` = `HistoryItem.
    /// lxmf_timestamp_f64` целевой строки (UI берёт прямо из ChatMsg).
    /// `emoji=""` ⇒ unreact (clear slot). node_loop делает local-echo
    /// синхронно (UI обновляется через `ReactionApplied` событие сразу,
    /// не ждёт delivery), затем HIT-only wire-send (no path ⇒ silent
    /// drop). Команда async, статуса не возвращает (волатильная meta).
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

    /// MSGR-TYPING (meta-LXMF): пнуть пиру typing-marker. Send-side
    /// debounce ≥5s между отправками контролируется UI (Android-стороной);
    /// здесь fire-and-forget HIT-only. Receiver видит → 8s indicator.
    pub async fn send_typing(&self, peer_hash_hex: String) -> Result<(), FfiError> {
        let peer_hash = parse_dest_hash(&peer_hash_hex)?;
        self.dispatch_command(CoreCommand::SendTyping { peer_hash })
            .await
    }

    /// SCRSEC-2 A (screen-policy): сообщить пиру текущее состояние тогла A
    /// (`no_screenshot`). Шлётся на открытии чата + при флипе тогла.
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

    /// MSGR-PROFILE (единица 16): послать пиру свой микро-аватар. Потолок
    /// (`avatar_max_bytes`) — геометрия ОДНОГО пакета, а не вкус: Resource-путь
    /// в v1 не построен, значит фото обязано уехать одним opportunistic-
    /// пакетом. Перебор потолка узел не отправит вовсе (громкий warn).
    pub async fn send_avatar(
        &self,
        peer_hash_hex: String,
        avatar: Vec<u8>,
    ) -> Result<(), FfiError> {
        let peer_hash = parse_dest_hash(&peer_hash_hex)?;
        self.dispatch_command(CoreCommand::SendAvatar { peer_hash, avatar })
            .await
    }

    /// MSGR-PROFILE: потолок аватара на проводе в байтах — чтобы Kotlin жал
    /// картинку под ТУ ЖЕ границу, а не под свою копию числа.
    pub fn avatar_max_bytes(&self) -> u32 {
        min_node::MAX_AVATAR_BYTES as u32
    }

    /// SCRSEC-2 уведомление: сообщить пиру «я сделал скриншот нашего чата».
    /// HIT-only opportunistic (mirror send_typing).
    pub async fn send_screenshot_taken(&self, peer_hash_hex: String) -> Result<(), FfiError> {
        let peer_hash = parse_dest_hash(&peer_hash_hex)?;
        self.dispatch_command(CoreCommand::SendScreenshotTaken { peer_hash })
            .await
    }

    /// GROUP-leave-wire S2: послать owner'у roster'а R сигнал «я выхожу».
    /// Caller (Android) уже выполнил локально `roster_delete(R)`; здесь
    /// только wire-нотификация. HIT-only opportunistic; path-miss → silent.
    ///
    /// `owner_hash_hex` — **LXMF delivery-dest** владельца
    /// ([`RosterInfo::owner_dest_hash_hex`]), не identity-hash: по нему идёт
    /// поиск в `path_table`, и по нему же приёмная сторона сверяет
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

    /// GROUP-remove-wire S2: owner посылает исключённому member'у сигнал
    /// «ты удалён из roster R». Caller (Android) уже выполнил локально
    /// `roster_remove_member`. HIT-only; path-miss → silent.
    ///
    /// `member_hash_hex` — **LXMF delivery-dest** исключённого
    /// ([`RosterMemberInfo::member_dest_hash_hex`]), не identity-hash.
    /// `member_identity_hex` принимается и в hybrid-, и в core-форме и
    /// приводится к core-64 (`wire_member_identity_hex`) — на провод едет
    /// только она.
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

    /// GROUP-FS F11-S1: создать MLS-группу с собой как owner'ом. `name`
    /// — UI-метка (хранится только на стороне Kotlin GroupStore, не в
    /// wire/MLS). `initial_members_hex` — LXMF dest-хеши (`ADDRESS_LEN`
    /// = 24 байта ⇒ 48 символов hex)
    /// будущих членов; node_loop генерирует pending-invite TTL=1h и шлёт
    /// `min:kp_req` opportunistic HIT-only. Группа существует сразу после
    /// `CreateGroup` (epoch=1, `members=[me]`); добавление членов идёт
    /// асинхронно через kp_resp + Welcome. Возврат `()` — `group_id`
    /// придёт в ближайшем `NodeEvent::GroupCreated`. См.
    /// `NodeCommand::CreateGroup` за полной семантикой.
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

    /// GROUP-FS F11-S1: добавить нового члена в существующую MLS-группу.
    /// `group_id_hex` — `Session::group_id_bytes` (hex; пришёл в
    /// `GroupCreated`/`GroupMemberAdded`). `member_dest_hash_hex` — LXMF
    /// dest-hash приглашаемого. Caller (UI) уже проверил role policy
    /// (owner/admin). node_loop регистрирует pending-invite TTL=1h и шлёт
    /// `min:kp_req`. UI прогресс через `GroupMemberAdded` /
    /// `GroupMemberInviteFailed`. См. `NodeCommand::AddGroupMember`.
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

    /// GROUP-FS F11-S1: отправить application-сообщение в MLS-группу.
    /// MLS encrypt → fan-out по одному LXMF на каждого known member'а
    /// (HIT-only opportunistic). Path-miss к конкретному члену = silent
    /// drop (epoch не страдает; member дёрнет pathfinder сам, увидев
    /// следующий Commit). Возврат — `send_id` для корреляции с будущим
    /// `SendReceipt`. См. `NodeCommand::SendGroupMessage`.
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

    /// GROUP-FS F8 S3: удалить члена из существующей MLS-группы.
    /// `group_id_hex` — `Session::group_id_bytes` (hex);
    /// `member_dest_hash_hex` — LXMF dest-hash удаляемого. node_loop делает
    /// `Session::remove_member_by_identity` + Commit fan-out HIT-only к
    /// оставшимся.
    ///
    /// Удалить можно того, чей MLS-credential нам известен: приглашённого
    /// нами лично (`kp_resp`) либо владельца группы (пара заводится на
    /// вступлении, из owner binding'а Welcome'а, но само удаление владельца
    /// запрещено). Прочих участников — нельзя, и это НЕ ошибка вызова:
    /// `Ok(())` здесь означает лишь «команда принята».
    ///
    /// Исход приходит событием: успех — [`NodeEvent::GroupMemberRemoved`],
    /// отказ — [`NodeEvent::GroupMemberRemoveFailed`]. Ждать надо обоих;
    /// молчания в ответ на эту команду быть не должно.
    /// См. `NodeCommand::RemoveGroupMember`.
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

    /// GROUP-ROLES S4: admin-действие смены роли участника (promote/demote).
    /// `group_id_hex` — `Session::group_id_bytes` (hex); `target_dest_hash_hex`
    /// — LXMF dest-hash участника; `new_role` = `Role::to_u8`
    /// (0=Owner/1=Admin/2=Member). node_loop строит commit нового
    /// реестра ролей (`GroupRegistry::change_role`), при успехе emit
    /// `GroupRoleChanged` и fan-out commit'а остальным членам. На reject
    /// (не-авторизован / `V` отказал / reserved-байт / unknown group) — log
    /// без события. См. `NodeCommand::ChangeGroupRole`.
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

    /// GROUP-ROLES S7: запросить snapshot ролей членов группы для UI-гидрации.
    /// `member_dest_hashes_hex` — UI-known dest_hashes (lowercase hex). node_loop
    /// читает авторитетный `role_of` каждого + openness и эмитит
    /// [`NodeEvent::GroupRolesSnapshot`]. Async fire-and-forget — ответ
    /// приходит событием, не через return (command→event, NodeCommand=Clone).
    /// Неизвестная Rust'у группа ⇒ пустой snapshot. См.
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

    /// `PKT-F10d` **G1**: «забери мою почту» с propagation-ноды.
    ///
    /// До неё хранимое на ноде уезжало **только пушем**: нода ждала announce
    /// получателя и сама тянулась к нему Link'ом. Значит доставка требовала,
    /// чтобы нода дотянулась в обратную сторону, — а получателю было нечем ни
    /// повторить попытку, ни узнать, лежит ли для него что-нибудь.
    ///
    /// Аргументов нет: куда идти, знает `propagation.node_dest_hex` в конфиге
    /// узла; чью почту забирать — собственный delivery-адрес. Fire-and-forget:
    /// ход синка приходит [`NodeEvent::PropagationSyncState`], сами сообщения —
    /// обычными [`NodeEvent::LxmfReceived`].
    ///
    /// Ответ ноды едет одним пакетом, поэтому в одной странице не больше
    /// `min_node::propagation_sync::MAX_SYNC_IDS` конвертов — но вызов
    /// забирает очередь ЦЕЛИКОМ: получив полную страницу, клиент сам просит
    /// следующую (`PKT-F10d-G1-SYNC-CAP`), пока очередь не кончится либо не
    /// упрётся в `MAX_SYNC_ROUNDS` страниц за сессию. Повторный вызов нужен
    /// только после отказа (`state = "failed"`, причина в `reason`).
    pub async fn sync_propagation(&self) -> Result<(), FfiError> {
        self.dispatch_command(CoreCommand::SyncPropagation).await
    }

    /// GROUP-FS F8 S3: добровольно покинуть MLS-группу. Local-drop +
    /// best-effort `min:mls_left` hint оставшимся через path_table.
    /// Honest-boundary: нативного SelfRemove мы не шлём (блокер НЕ в
    /// openmls — `leave_group`/`leave_group_via_self_remove` там публичны, а
    /// в `min-ratchet` нет обработки Proposal'ов, см.
    /// `GROUP-SELF-REMOVE-NO-PROPOSAL`), поэтому epoch остальных НЕ
    /// продвигается автоматически; owner должен вручную сделать
    /// `remove_group_member`, чтобы убрать leaf ушедшего. UI на self-side получает
    /// `GroupLeft`, на peer-side — `GroupMemberLeft`. См.
    /// `NodeCommand::LeaveGroup`.
    pub async fn leave_group(&self, group_id_hex: String) -> Result<(), FfiError> {
        let group_id = hex::decode(group_id_hex.trim())
            .map_err(|e| FfiError::InvalidArgument(format!("group_id_hex not valid hex: {e}")))?;
        self.dispatch_command(CoreCommand::LeaveGroup { group_id })
            .await
    }

    /// GROUP-FS F10 S1: добавить `member_dest_hash_hex` в admin-block list
    /// группы. Не per-node-local: GROUP-ROLES S6c рассылает действие signed
    /// `min:member_block`'ом и сводит копии LWW-регистром. Idempotent.
    /// Эффект: последующие `min:kp_req` от этого dest_hash silent-drop;
    /// `add_group_member` с этим dest_hash → `GroupMemberBlockedReject`.
    /// UI ack через `NodeEvent::GroupMemberBlocked`.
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

    /// GROUP-FS F10 S1: убрать `member_dest_hash_hex` из admin-block list.
    /// Зеркало [`Self::block_group_member`], idempotent.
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

    /// GROUP-FS F10 S4: запросить новый 32-байт QR-invite token. Owner-side.
    /// Ack: `NodeEvent::InviteTokenGenerated{group_id_hex, token_hex}`. UI
    /// собирает QR-URL `min://invite?gid=...&inviter=<self_hex>&token=<token_hex>`.
    pub async fn generate_invite_token(&self, group_id_hex: String) -> Result<(), FfiError> {
        let group_id = hex::decode(group_id_hex.trim())
            .map_err(|e| FfiError::InvalidArgument(format!("group_id_hex not valid hex: {e}")))?;
        self.dispatch_command(CoreCommand::GenerateInviteToken { group_id })
            .await
    }

    /// GROUP-FS F10 S4: scanner-side accept. Сканер передаёт token из QR-кода
    /// inviter'у. Inviter валидирует token + триггерит AddGroupMember(self).
    /// UI ждёт `GroupCreated` (welcomed-path) либо тишину (token unknown/expired).
    ///
    /// `GROUP-FABRICATED-IN-OWNERS-NAME`: `inviter_key_hex` (64 hex) и
    /// `group_id_hex` — поля `key` и `gid` того же QR. **Оба обязательны и
    /// оба отвергаются пустыми.** Это и есть место, где «gid не назван»
    /// становится отказом, а не тихо пропущенной сверкой: пропусти её здесь —
    /// и пин перестал бы держать «куда», оставаясь при этом на вид взведённым.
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

    /// `GROUP-UNPINNED-WELCOME-JOINS-SILENTLY`: ответ человека на строку
    /// вопроса (`NodeEvent::GroupInviteOffered`). `accept = true` вступает по
    /// тем самым байтам Welcome'а, которые узел придержал; `false` забывает
    /// их и возвращает в пул KeyPackage, который это приглашение держало.
    /// Отправителю не уходит ничего ни в том, ни в другом случае. Строки для
    /// `sender_hex` уже нет (истекла или отвечена) ⇒ тихий no-op.
    pub async fn answer_group_invite(
        &self,
        sender_hex: String,
        accept: bool,
    ) -> Result<(), FfiError> {
        let sender = parse_dest_hash(&sender_hex)?;
        self.dispatch_command(CoreCommand::AnswerGroupInvite { sender, accept })
            .await
    }

    /// A-S4d: отправить LXMF поверх Established secure session.
    /// Strict-explicit: нет session ⇒ caller получит SendStatus::Failed
    /// через `NodeEvent::SendReceipt` (НЕ молчаливый fallback).
    /// PQ-BODY-1 P1a: полный паритет 1-1 тела с `send_lxmf`
    /// (ttl/reply/image/files). `PKT-F12-mtu-policy`: крупное вложение едет
    /// Resource'ом поверх secure-Link'а (тем же MLS-шифротекстом), НЕ
    /// opportunistic-fallback'ом; `Failed` остался за потолком Resource'а.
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

    /// SEC-9: APPLOCK lock — обнулить DEK heap-копию И заблокировать
    /// живой `min_store::Store` в `node_loop`'е. Idempotent.
    /// Caller (Kotlin `AppContainer.lock`) должен ВСЕГДА звать этот метод,
    /// даже если процесс не активен: обнуление self.dek = honest accounting
    /// (DEK не переживает locked-screen seizure ⇒ at-rest Tier-2 цел).
    /// `NotRunning` НЕ-fatal — caller игнорирует (нет live node_loop → нет
    /// reactive пути, который надо гейтить).
    ///
    /// SEC-9 dispatch-race (accepted residual, 2026-07-15): `store.lock()`
    /// срабатывает только когда `node_loop` дренит `DekLock`, поэтому DEK
    /// остаётся в RAM на длину command-dispatch окна после возврата отсюда
    /// (граница = loop drain-latency; дольше под длинным inbound `.await`).
    /// Это НЕ at-rest утечка: записи в окне идут через `seal_col` (sealed
    /// живым DEK, Tier-2), confidentiality на диске идентична post-lock spool.
    /// Остаток = маргинальная RAM-резидентность DEK против live RAM-extraction
    /// противника, который равно захватил бы устройство *разлоченным* (макс.
    /// резидентность); process-kill покрыт `Zeroizing` Drop. Zero-window фикс
    /// (shared `AtomicBool` в seal/open) диспропорционален — записи уже
    /// зашифрованы.
    pub async fn lock_dek(&self) -> Result<(), FfiError> {
        // Сначала обнуляем FFI-side копию (sync), чтобы любой будущий
        // dek_unlocked() отдавал DekLocked. Mutex lock короткий; замена
        // на `Locked` дропает `Zeroizing` ⇒ ключ стёрт.
        if let Ok(mut guard) = self.dek.lock() {
            *guard = DekState::Locked;
        }
        // Затем сигналим live node_loop'у (если запущен). NotRunning =
        // best-effort: caller всё равно хотел lock — heap-копия уже стёрта.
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

    /// SEC-9: APPLOCK unlock — восстановить DEK и разблокировать живой Store.
    /// Caller передаёт DEK байтами (Kotlin re-unseal'ит из Keystore). Длина
    /// ровно 32 = AES-256 (red-line); иной размер → Err.
    pub async fn unlock_dek(&self, dek: Vec<u8>) -> Result<(), FfiError> {
        // SEC-4-cleanup #2: обернуть FFI-input в Zeroizing, чтобы Vec
        // heap-buffer был zeroize'д при drop (FFI-border plaintext DEK).
        let dek = Zeroizing::new(dek);
        let dek_arr = <[u8; 32]>::try_from(dek.as_slice())
            .map_err(|_| FfiError::InvalidArgument("SEC-9 DEK must be exactly 32 bytes".into()))?;
        // Сначала восстанавливаем FFI-side копию (sync), чтобы dek_copy()
        // вернул Some.
        if let Ok(mut guard) = self.dek.lock() {
            *guard = DekState::Unlocked(Zeroizing::new(dek_arr));
        }
        // Затем сигналим live node_loop'у. NotRunning = best-effort.
        // PROD-FFI-DROP-PATHS: reliable `send().await`, НЕ `try_send` — потеря
        // DekUnlock при полном буфере оставляла бы store locked ⇒ дроп всех
        // входящих. node_loop дренит commands_rx независимо от `self.state`
        // (его держим здесь) ⇒ backpressure, без deadlock.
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

    /// FT-net4 bug-2/7 (sealed inbound spool, M3): Privacy-тоггл «Доставка
    /// в фоне». `true` ⇒ входящее при locked-DEK копится в sealed spool и
    /// доезжает на unlock (`drain_inbound_spool`); `false` ⇒ прежний
    /// hard-lock (drop). Android — источник истины (prefs
    /// `KEY_BACKGROUND_DELIVERY`); re-push на каждом старте узла + при смене
    /// тогла. Fire-and-forget по образцу `lock_dek`; NotRunning =
    /// best-effort (узел подхватит на следующем re-push при старте).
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

    /// MSGR-DELIVERY (SIM-FIND-8): ручной повтор недоставленного сообщения.
    ///
    /// Воскрешает СУЩЕСТВУЮЩУЮ строку очереди по `send_id` — тот же пузырь в
    /// UI, тот же транспорт, что у оригинала. Раньше кнопка «Повторить» звала
    /// обычный `send_lxmf`, из-за чего повтор secure-сообщения молча уходил
    /// opportunistic-путём. Статус приедет обычными `SendReceipt`-событиями.
    pub async fn outbox_resend(&self, send_id: String) -> Result<(), FfiError> {
        self.dispatch_command(CoreCommand::ResendOutbox { send_id })
            .await
    }

    /// MSGR-DELIVERY (SIM-FIND-8): Privacy-тоггл «Досылка в фоне» —
    /// зеркало [`Self::set_background_delivery`] для ИСХОДЯЩИХ. `true` ⇒
    /// очередь неподтверждённых сообщений досылается и при свёрнутом
    /// приложении (пересылается сохранённый шифротекст, device-DEK не нужен);
    /// `false` ⇒ повторы ждут возвращения в приложение. Android — источник
    /// истины (prefs), re-push на старте узла + при смене тогла.
    /// Fire-and-forget, как у соседа.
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

    /// MSGR-PROFILE: обновить self-статус в live announce `app_data`.
    /// Fire-and-forget по образцу `set_background_delivery`: команда
    /// перехватывается в `node_loop`, пересобирает `announce_app_data`, и
    /// следующий announce-тик несёт новый статус пирам. Android — источник
    /// истины (`ProfileStore`); push после старта узла + при редактировании.
    /// `NotRunning` = best-effort (узел подхватит статус на следующем push).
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

    /// Kotlin: BLE-пир подключён, GATT-MTU согласован. `peer_id` —
    /// ровно [`ADDRESS_LEN`] байт identity-hash (D2; Kotlin читает
    /// Identity-char или
    /// принимает 16B первым пакетом — так устроен connect-flow `ble-reticulum`).
    pub async fn ble_peer_connected(&self, peer_id: Vec<u8>, mtu: u16) -> Result<(), FfiError> {
        let peer = ble_peer_id(&peer_id)?;
        let mtu = ble_mtu(mtu)?;
        self.push_ble_inbound(BleInbound::PeerConnected { peer, mtu })
            .await
    }

    /// Kotlin: BLE-пир отключён (все его адреса; identity-level D2).
    pub async fn ble_peer_disconnected(&self, peer_id: Vec<u8>) -> Result<(), FfiError> {
        let peer = ble_peer_id(&peer_id)?;
        self.push_ble_inbound(BleInbound::PeerDisconnected { peer })
            .await
    }

    /// Kotlin: сырой GATT-чанк от пира (после identity-handshake).
    /// Реассембли + parse — в ядре (D1: Rust владеет фрагментацией).
    pub async fn ingest_ble_chunk(&self, peer_id: Vec<u8>, chunk: Vec<u8>) -> Result<(), FfiError> {
        let from = ble_peer_id(&peer_id)?;
        self.push_ble_inbound(BleInbound::Chunk { from, chunk })
            .await
    }

    /// Long-poll исходящий BLE-чанк (ядро → Kotlin-радио). `None` —
    /// узел остановлен / не BLE-режим (канал закрыт).
    ///
    /// **Single-consumer контракт** (как [`recv_event`]): держит lock
    /// на `ble_outbound` через await — один Kotlin-loop. Lock берётся
    /// ТОЛЬКО на `ble_outbound`, не на `state` (иначе висящий вызов
    /// deadlock'нул бы `stop()`).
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

        // `SEND-WITHOUT-TRANSPORT-NOT-PERSISTED`: разбор написанного, пока не
        // было включено ни одного транспорта, теперь делает сам `node_loop`
        // (`AWAITING-TRANSPORT-DRAIN-CAP-64` — см. `drain_awaiting_transport_at_startup`
        // в `min-node`), сразу после конструирования `NodeLoopState`, до
        // главного `select!`. Здесь эта строка больше не нужна: `node_loop`
        // диспетчирует напрямую, минуя канал команд и его предел.
        //
        // `GROUP-CHANNEL-SEND-WITHOUT-TRANSPORT-LOST`: то же самое для двух
        // оставшихся отправителей — `send_group_message` и обеих веток
        // `roster_post`. Ждущие строки живут в чатах (`group_inbox` /
        // `roster_posts`), а не в `outbox`, поэтому и разбираются отдельно.
        // ⚠️ Эти два по-прежнему идут через канал команд и делят его
        // `COMMANDS_BUFFER` (64) — 1-1 больше не отъедает часть бюджета
        // (см. выше), но сам предел для группы/roster остаётся: у него
        // тот же класс проблемы, что чинил `AWAITING-TRANSPORT-DRAIN-CAP-64`,
        // просто не тот же экземпляр. Этой правкой не расширено, отдельной
        // задачей остаток пока не заведён.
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

    /// REFACTOR-1: единый helper для всех `NodeApi` send-методов — взять lock
    /// на `state`, проверить `Running`, non-blocking `try_send` команды в
    /// `commands_tx`. Семантика ошибок идентична inline-варианту: `Full →
    /// Transport("command buffer full")`, `Closed → NotRunning`. Helper
    /// возвращает `NotRunning` если узел не запущен; lock-aware методы с
    /// best-effort семантикой (`lock_dek`/`unlock_dek`) держат собственный
    /// `if let Some(state)` и НЕ используют этот helper.
    /// Единица 12: собственный LXMF dest-hash по имени identity.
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

    /// Шаг 6 S3: Kotlin-радио → ядро. Один inbound `BleInbound`
    /// (non-blocking `try_send` — backpressure-drop как UDP). В
    /// приватном (НЕ `#[uniffi::export]`) блоке: `BleInbound` —
    /// foreign-тип, не uniffi-liftable; экспортируемые обёртки
    /// (`ble_peer_connected`/`ingest_ble_chunk`/…) берут uniffi-типы.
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

    /// SEC-13: путь identity-файла под hashed-стем. Перед возвратом
    /// выполняет idempotent миграцию legacy `{name}.identity`/`.seed`
    /// (rename → hashed) — один раз на первый load после апгрейда.
    fn identity_path(&self, name: &str) -> Result<PathBuf, FfiError> {
        migrate_legacy_pair_if_needed(&self.config_dir, name)?;
        identity_file_path(&self.config_dir, name)
    }

    /// SEC-1: атомарная запись `bytes` с правами 0600 — пишем в `<path>.tmp`
    /// (0600 + fsync) затем `rename` (атомарно на одной ФС). Краш при
    /// миграции legacy→sealed НЕ оставит обрезанный/битый key-файл (read-
    /// legacy-then-overwrite — опасный шаг; tmp+rename делает его безопасным).
    /// Parent dir создаётся с 0700.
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

    /// Сохранить identity: sealed под device-DEK (если задан) либо legacy
    /// plaintext. `force=false` + существующий файл → `AlreadyExists`
    /// (семантика как у `save_identity` — тихая перезапись = потерянный ключ).
    fn write_identity(
        &self,
        path: &std::path::Path,
        id: &PrivateIdentity,
        force: bool,
    ) -> Result<(), FfiError> {
        // SEC-9: dek_unlocked() читает Mutex'д значение под коротким lock'ом.
        // `Locked` ⇒ отказ, а НЕ ветка `None` (plaintext-запись ключа).
        match self.dek_unlocked()? {
            Some(dek) => {
                if path.exists() && !force {
                    return Err(FfiError::AlreadyExists(path.display().to_string()));
                }
                // SEC-4: см. id_priv-binding выше в init_with_mnemonic.
                let id_priv = id.private_bytes();
                let blob = at_rest::seal(&id_priv[..], &dek, ID_AT_REST_DOMAIN, ID_AT_REST_PLACE);
                Self::atomic_write_0600(path, &blob)
            }
            None => Ok(save_identity(path, id, force)?),
        }
    }

    /// Загрузить identity, автоопределяя формат (маркер `MNK1` → sealed,
    /// иначе 64B legacy plaintext). Если файл legacy, а DEK задан — молча
    /// мигрировать (re-seal атомарно, `tracing::info!`): один раз при
    /// первом запуске после апгрейда.
    fn read_identity(&self, path: &std::path::Path) -> Result<PrivateIdentity, FfiError> {
        Self::read_identity_with_dek(path, self.dek_copy())
    }

    /// PROD-ASYNC-BLOCKING-IO: версия `read_identity` без `&self` — принимает
    /// уже снятую байт-копию DEK ⇒ вызывается из `spawn_blocking`-замыкания
    /// (`'static`, не держит Mutex'ы узла на блокирующем пуле).
    fn read_identity_with_dek(
        path: &std::path::Path,
        dek_opt: Option<[u8; 32]>,
    ) -> Result<PrivateIdentity, FfiError> {
        let buf = std::fs::read(path).map_err(|e| FfiError::Io(e.to_string()))?;
        if at_rest::is_sealed(&buf) {
            let dek = dek_opt.as_ref().ok_or_else(|| {
                FfiError::Identity("identity sealed, но DEK не предоставлен".into())
            })?;
            let bytes = unseal_file(path, &buf, dek, ID_AT_REST_DOMAIN, ID_AT_REST_PLACE)?;
            let arr = <[u8; 64]>::try_from(bytes.as_slice()).map_err(|_| {
                FfiError::Identity(format!("sealed identity bad len {}", bytes.len()))
            })?;
            return Ok(PrivateIdentity::from_private_bytes(&arr));
        }
        // legacy plaintext: ровно 64B (X25519||Ed25519).
        let arr = <[u8; 64]>::try_from(buf.as_slice())
            .map_err(|_| FfiError::Identity(format!("identity bad size {}", buf.len())))?;
        let id = PrivateIdentity::from_private_bytes(&arr);
        if let Some(dek) = dek_opt.as_ref() {
            // SEC-4: см. id_priv-binding выше.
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

    /// SEC-13: путь sealed-entropy файла под hashed-стем. Миграция
    /// legacy `{name}.seed` идёт совместно с `.identity` (через
    /// `migrate_legacy_pair_if_needed`); тут отдельный rename не нужен.
    fn seed_path(&self, name: &str) -> Result<PathBuf, FfiError> {
        migrate_legacy_pair_if_needed(&self.config_dir, name)?;
        seed_file_path(&self.config_dir, name)
    }

    /// Запечатать 128-бит entropy мнемоники под device-DEK (отдельный
    /// at-rest-домен `MNEMONIC_AT_REST_DOMAIN`). Без DEK — no-op (честно:
    /// plaintext entropy at-rest недопустим; мнемоника отдана лишь на create).
    fn write_sealed_entropy(&self, name: &str, phrase: &str, force: bool) -> Result<(), FfiError> {
        // SEC-9: dek_unlocked() — короткий Mutex lock; `Locked` ⇒ отказ,
        // а НЕ тихий no-op ветки `None`.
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

    /// Путь к `messages.db` идентичности `name`.
    ///
    /// `FFI-OPEN-STORE-CREATES-ON-READ`: метод не звал `validate_identity_name`
    /// (в отличие от `identity_file_path`/`seed_file_path`) и безусловно делал
    /// `create_dir_all` ⇒ любой ЧИТАЮЩИЙ FFI-вызов с опечаткой в имени молча
    /// заводил каталог и полную пустую БД со всеми миграциями. Валидация на
    /// боевом пути происходила случайно — через `prepare_node`, который зовёт
    /// `identity_path` раньше; 17 сайтов через `open_store` не звали вовсе.
    /// Без валидации `history("../evil")` создавал каталог и БД **вне**
    /// `config_dir`.
    ///
    /// ⚠️ Остаток: валидное, но незнакомое имя (опечатка `alcie`) по-прежнему
    /// заводит пустой стор — контракт «несуществующий store → `Ok(vec![])`»
    /// заморожен `ffi_lifecycle::history_empty_when_no_store` и меняет
    /// поведение 17 FFI-методов вместе с Kotlin-стороной.
    fn store_path(&self, name: &str) -> Result<PathBuf, FfiError> {
        validate_identity_name(name)?;
        let dir = self.config_dir.join(name);
        std::fs::create_dir_all(&dir).map_err(|e| FfiError::Io(e.to_string()))?;
        Ok(dir.join("messages.db"))
    }

    /// ROSTER R-S3 — открыть `messages.db` под текущей identity с device-DEK
    /// (если задан). Используется FFI-методами roster_*; node_loop держит
    /// собственный Store внутри `min_node::NodeContext`.
    fn open_store(&self, identity: &str) -> Result<min_store::Store, FfiError> {
        let path = self.store_path(identity)?;
        min_store::Store::open(&path, self.dek_unlocked()?)
            .map_err(|e| FfiError::Store(e.to_string()))
    }

    /// Загрузить `config.toml` из `<config_dir>/config.toml`. Отсутствие
    /// файла → default (silent). Ошибка парсинга → warn + default, чтобы
    /// бытовая опечатка не блокировала запуск узла.
    ///
    /// `FFI-CONFIG-ERRORS-SWALLOWED`: факт подмены запоминается в
    /// [`NodeApi::config_fallback`], иначе он остаётся только в logcat.
    fn load_config(&self) -> min_node::config::Config {
        let (config, fallback) = Self::load_config_reporting(&self.config_dir.join("config.toml"));
        self.remember_config_fallback(fallback);
        config
    }

    /// `FFI-CONFIG-ERRORS-SWALLOWED`: та же посадка, что была (`warn` +
    /// дефолт, узел стартует — решение автора 2026-09-01, fail-closed
    /// отвергнут), но теперь она ВОЗВРАЩАЕТ факт подмены, а не только
    /// печатает его.
    ///
    /// Пара, а не `Result`: вызывающему всегда нужен конфиг — и на подмене
    /// тоже. `Result` заставил бы каждого решать заново, стартовать ли, и
    /// ровно так вернулся бы отвергнутый fail-closed.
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

    /// Запомнить исход последней загрузки. Пишется и `None` — иначе
    /// исправленный пользователем конфиг оставлял бы плашку висеть навсегда.
    fn remember_config_fallback(&self, fallback: Option<ConfigFallback>) {
        if let Ok(mut guard) = self.config_fallback.lock() {
            *guard = fallback;
        }
    }

    /// `NODE-CONFIG-ERRORS-UNTYPED`: короткое имя причины отказа — различитель
    /// «опечатка в файле» против «файл просит неподдержанного», взятый по
    /// ЗНАЧЕНИЮ ошибки, а не по подстроке в её тексте.
    ///
    /// Разбор исчерпывающий намеренно: новый вариант `ConfigError` не уедет
    /// молча в ветку «прочее» — он здесь не соберётся.
    ///
    /// ⚠️ Посадку НЕ меняет. `load_config_reporting` как подменял конфиг
    /// дефолтом, так и подменяет — развилка `FFI-CONFIG-ERRORS-SWALLOWED`
    /// решена автором 2026-09-01 в пользу варианта 3 («сказать в
    /// интерфейсе»), и этот различитель — то, ЧТО там говорится: он уходит
    /// в [`ConfigFallback::kind`] и наружу через
    /// [`NodeApi::config_fallback`].
    fn config_error_kind(err: &min_node::config::ConfigError) -> &'static str {
        use min_node::config::ConfigError;
        match err {
            ConfigError::Read { .. } => "read",
            ConfigError::Malformed { .. } => "malformed",
            ConfigError::Unsupported { .. } => "unsupported",
        }
    }

    /// PROD-ASYNC-BLOCKING-IO: подготовить узел (identity + Store + config) на
    /// блокирующем пуле через `spawn_blocking`. На 2-воркерном мобильном
    /// рантайме синхронный SQLite-migrate / identity-decrypt прямо на воркере
    /// = голодание исполнителя; `spawn_blocking` освобождает воркер на время
    /// блокирующей FS/SQLite-работы (вызывающий `start_*` держит `self.state`,
    /// но воркер yield'ит на `.await` ⇒ TOCTOU-инвариант guard'а цел, а
    /// голодание снято). Path-деривация (мелкий stat/mkdir) остаётся на воркере.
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
        // `FFI-CONFIG-ERRORS-SWALLOWED`: запоминаем ПОСЛЕ join'а — в замыкании
        // `self` нет по построению (оно `move` и переживает воркер).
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

    /// SEC-9: получить байт-копию текущего DEK для передачи в
    /// `min_store::Store::open` (сигнатура `Option<[u8; 32]>` by value).
    /// Mutex держится коротко — копия делается под lock'ом, lock сразу
    /// отпускается. Если `lock_dek()` уже сработал → `None`.
    ///
    /// Зовётся ТОЛЬКО с fail-closed путей, где `None` уже означает отказ
    /// (`read_identity_with_dek`, `identity_mnemonic`: sealed-файл без DEK →
    /// `Err`). Там, где `None` означает «работать в открытую», нужен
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

    /// SEC-9 `FFI-DEK-NONE-CONFLATES-LOCKED-AND-ABSENT`: DEK для операций,
    /// где `None` означает «passthrough / открытым текстом» — прежде всего
    /// `min_store::Store::open`. Различает законный legacy-режим
    /// (`Absent` → `Ok(None)`) и стёртый ключ (`Locked` → `Err`), которые
    /// `dek_copy()` сливал в один `None`.
    fn dek_unlocked(&self) -> Result<Option<[u8; 32]>, FfiError> {
        match self.dek.lock() {
            Ok(g) => match &*g {
                DekState::Unlocked(k) => Ok(Some(**k)),
                DekState::Absent => Ok(None),
                DekState::Locked => Err(FfiError::DekLocked),
            },
            // Poison'нутый mutex = состояние DEK неизвестно ⇒ fail-closed.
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
        // IDEXPORT #1 (advisor #4): DEK зануляется при drop — иначе
        // «zeroize DEK in-memory» при logout = ложь. S3 resettable-holder
        // дропает Arc<NodeApi> на logout → этот Drop стирает ключ.
        // SEC-9: поле теперь Mutex<DekState> — Drop Zeroizing'а сам
        // зануляет; явная замена на `Locked` гарантирует выполнение
        // даже если Mutex poison'нут (best-effort).
        if let Ok(mut guard) = self.dek.lock() {
            *guard = DekState::Locked;
        }
        // shutdown_background: если NodeApi дроп'нут из tokio context (Kotlin
        // coroutine), обычный Runtime::drop паникует. background-вариант
        // не блокирует и не паникует. Worst case — фоновые tasks дотянутся.
        if let Ok(mut guard) = self.runtime.lock() {
            if let Some(rt) = guard.take() {
                rt.shutdown_background();
            }
        }
    }
}

/// Стабильный URL-формат адреса peer'а для FFI. Не полагаемся на `Debug`
/// (он не стабилен между релизами std/min-transport):
/// - TCP → `tcp://127.0.0.1:54321`
/// - UDP → `udp://[fe80::1%eth0_index]:port` (link-local IPv6 со scope_id).
/// - BLE → `ble://<hex>` ([`ADDRESS_LEN`]-байтовый identity-hash, D2; НЕ MAC).
fn fmt_transport_addr(addr: &TransportAddr) -> String {
    match addr {
        TransportAddr::Tcp(sock) => format!("tcp://{sock}"),
        TransportAddr::Udp { addr, scope_id } => {
            format!("udp://[{addr}%{scope_id}]")
        }
        TransportAddr::Ble(id) => format!("ble://{}", hex::encode(id)),
    }
}

/// Распарсить hex-строку destination_hash в `[u8; ADDRESS_LEN]`. Ошибка → `InvalidArgument`.
/// Одна точка, где `KnownDest` превращается в [`PqBinding`]. Обе публичные
/// формы (одиночная и пакетная) обязаны отвечать ОДИНАКОВО, поэтому правило
/// живёт здесь в единственном экземпляре.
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

/// Шаг 6 S3: валидировать сырой BLE peer-id (Kotlin шлёт `Vec<u8>`) —
/// ровно [`ADDRESS_LEN`] байт identity-hash (D2).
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

/// `BLE-FFI-MTU-UNVALIDATED-PANIC-ABORT`: валидировать GATT-MTU, пришедший
/// от Kotlin-радио.
///
/// Место стража здесь, а не «где-нибудь». MTU уходит в карту `peers` и оттуда —
/// в `BleFragmenter::new`, который на `mtu <= HEADER_SIZE` **паникует**
/// (документированный инвариант, не runtime-вход). До `PROD-FFI-PANIC` в
/// release стоял `panic = "abort"`, и непроверенное число с этой границы
/// роняло бы процесс целиком; сегодня барьер UniFFI такую панику ловит, но
/// отдаёт её `InternalException`'ом вместо названной причины отказа.
/// Kotlin-плечо своё значение зажимает
/// (`BleRadioManager.negotiatedMtu`/`onMtuChanged` → `coerceIn(MIN_MTU, MAX_MTU)`),
/// но валидация, живущая только на дальней половине шва, не валидация:
/// экспортированный `ble_peer_connected` зовут снаружи Kotlin'а те же тесты и
/// любой будущий клиент FFI.
fn ble_mtu(mtu: u16) -> Result<u16, FfiError> {
    if !(MIN_BLE_MTU..=MAX_BLE_MTU).contains(&mtu) {
        return Err(FfiError::InvalidArgument(format!(
            "ble mtu must be {MIN_BLE_MTU}..={MAX_BLE_MTU}, got {mtu}"
        )));
    }
    Ok(mtu)
}

/// Сгенерировать псевдо-уникальный `send_id`. Не криптостойкий — нужна лишь
/// уникальность в рамках одного `NodeApi`-инстанса для корреляции
/// `SendReceipt`. Формат: `snd-<unix_ms>-<rand>`.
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

/// Wall-clock unix-ms (для timestamp'ов roster/member). Single source of truth
/// для ROSTER R-S3: clamp на 0 при невозможном backdrift (UNIX_EPOCH в будущем).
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

/// A-S4-group-wire S3: 64-hex Ed25519 verifying-key (= rel_from автора в
/// roster-view) → 32B. Канон blocked_identity для per-roster block-списка.
fn parse_ed25519_hex(s: &str) -> Result<[u8; 32], FfiError> {
    let v = hex::decode(s).map_err(|e| FfiError::InvalidArgument(format!("ed25519_hex: {e}")))?;
    <[u8; 32]>::try_from(v.as_slice()).map_err(|_| {
        FfiError::InvalidArgument(format!("ed25519_hex: expected 32 bytes, got {}", v.len()))
    })
}

/// S8c: member identity = hybrid (2016B = core 64 + ML-DSA-65 pub 1952).
/// Android поставляет полную bound-identity контакта (из его announce) ⇒
/// roster хранит 2016B, адресуем binding-хешем.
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

/// ROSTER-DESTHASH: адрес участника/владельца roster'а — его **LXMF
/// delivery-dest** ([`ADDRESS_LEN`] байт), а НЕ `PublicIdentity::hash()`.
///
/// Почему именно delivery-dest: `path_table` ключуется адресами из announce'ов
/// (`Destination::single_input(id, "lxmf", ["delivery"]).hash`), и приёмная
/// сторона сверяет `lxmf.source_hash` — тоже delivery-dest
/// (`min-lxmf::lxmf_source_hash`). Identity-hash той же ширины в path-table не
/// найдётся никогда, а компилятор подстановку не заметит: обе величины —
/// `[u8; ADDRESS_LEN]`.
///
/// Функция существует, чтобы формула жила в одном месте на Rust-стороне.
/// Kotlin-зеркало (`ui/rosters/RosterHash.kt`, снято этим коммитом) считало
/// `SHA-256(pubkey)[..16]` и требовало 128-символьный hex — на живом
/// hybrid-identity (4032 символа) оно возвращало `null`, и wire-сигналы
/// `send_roster_remove` / `send_roster_leave` не уходили ни разу.
fn lxmf_dest_hash_hex(identity_bytes: &[u8]) -> Result<String, FfiError> {
    let pub_id = PublicIdentity::from_hybrid_bytes(identity_bytes)
        .map_err(|e| FfiError::Identity(format!("roster identity: {e}")))?;
    let dest = Destination::single_input(&pub_id, LXMF_APP, LXMF_ASPECTS)
        .map_err(|e| FfiError::Identity(format!("roster lxmf dest: {e}")))?;
    Ok(dest.hex_hash())
}

/// GROUP-remove-wire: по проводу едет **core-64** identity исключённого
/// ([`min_identity::CORE_PUBLIC_LEN`] байт = 128 hex) — ровно столько парсит
/// приёмная сторона (`min-node::parse_member_identity_hex`, гейт `len != 128`).
/// Store при этом держит hybrid ([`min_identity::HYBRID_PUBLIC_LEN`]), и именно
/// его отдаёт UI в `RosterMemberInfo` ⇒ нормализуем здесь, а не у caller'а:
/// формат провода не должен зависеть от того, что оказалось под рукой у UI.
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
    //! IDEXPORT #3 — приватные helper'ы (codec + force-strong). Public
    //! FFI-поток (export→parse→apply) покрыт `tests/backup_roundtrip.rs`.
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
        // Пол политики: ровно 12 символов, ровно 2 класса.
        assert!(ensure_strong_backup_passphrase("abcdefghijk1").is_ok());
        // 11 символов — ступенью ниже пола.
        assert!(ensure_strong_backup_passphrase("abcdefghij1").is_err());
        // 12+ символов, но ОДИН класс.
        assert!(ensure_strong_backup_passphrase("abcdefghijkl").is_err());
        // ...и он же, доросший до 20 — фраза из слов, требование снято.
        assert!(ensure_strong_backup_passphrase("horsebatterystapleclip").is_ok());
        // 19 символов одного класса — на символ ниже снятия.
        assert!(ensure_strong_backup_passphrase("abcdefghijklmnopqrs").is_err());
        // Ослабление против прежних >=14/>=3 — осознанное и проверяемое:
        // эти два прежняя политика отвергала, нынешняя принимает.
        assert!(ensure_strong_backup_passphrase("Abc1!Abc1!Abc").is_ok());
        assert!(ensure_strong_backup_passphrase("Abcdefghijklmn").is_ok());
        // Длина считается по символам (Unicode), не по байтам.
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
            "Пароль12345!",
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
        // || dek(32) || name_len(u16) || name || db`. Decode инвариантен
        // к длине, encode определяется по entropy.len().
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
        // SEC-17 regression: 12-слов путь обязан давать байт-идентичный
        // pre-SEC-17 V1 layout (иначе backup'ы пользователей, созданные
        // до апгрейда, не сойдутся при load). Контракт: первый байт = 1
        // (не 2); следом 16 байт entropy БЕЗ entropy_len-байта.
        let e = ent();
        let dek = [0x42u8; 32];
        let blob = backup_bundle_encode(&e, &dek, "alice", b"x").unwrap();
        assert_eq!(blob[0], super::BACKUP_BUNDLE_VER_V1);
        assert_eq!(&blob[1..1 + mnemonic::ENTROPY_LEN], &e[..]);
    }

    #[test]
    fn bundle_encode_rejects_bad_entropy_len() {
        // PROD-FFI-PANIC: неподдерживаемая длина entropy → `Err`, не `panic!`
        // (паника на границе ловится, но приходит `InternalException`'ом).
        let dek = [0x42u8; 32];
        let bad = [0u8; 24]; // ни 16 (V1), ни 32 (V2)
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

        // обрезанный заголовок V1
        assert!(matches!(
            backup_bundle_decode(&good[..BACKUP_BUNDLE_HEAD_V1 - 1]).unwrap_err(),
            FfiError::InvalidArgument(_)
        ));
        // неподдерживаемая версия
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
        // имя с path-сепаратором отбивается (path-traversal)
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
    //! WIDTH-DRIFT S2: FFI-экспорт ширины адреса. Non-circular: сверяется с
    //! `min_identity::ADDRESS_LEN`, а не с числовым литералом.
    use super::*;

    #[test]
    fn address_len_export_matches_identity_constant() {
        assert_eq!(address_len() as usize, ADDRESS_LEN);
    }

    #[test]
    fn ble_peer_id_accepts_exactly_exported_width() {
        // Ширина, которую Kotlin получает из `address_len()`, обязана быть той
        // же, что принимает BLE-приём. Раньше Kotlin слал 16B → InvalidArgument.
        let n = address_len() as usize;
        assert!(ble_peer_id(&vec![0u8; n]).is_ok());
        assert!(ble_peer_id(&vec![0u8; n - 1]).is_err());
        assert!(ble_peer_id(&vec![0u8; n + 1]).is_err());
    }
}

#[cfg(test)]
mod roster_dest_hash_tests {
    //! ROSTER-DESTHASH: адрес, которым UI адресует wire-сигналы roster'а.
    //! Non-circular: ожидаемое значение строится независимым путём
    //! (`Destination::single_input`), а не тем же хелпером.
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

        assert_eq!(got, lxmf_dest_of(&id), "адрес = LXMF delivery-dest");
        assert_eq!(got.len(), ADDRESS_LEN * 2);
        // Контрфакт к мёртвому Kotlin-зеркалу: оно считало identity-hash
        // (`SHA-256(pubkey)[..ADDRESS_LEN]`). Величина той же ширины, но в
        // path_table её нет — сигнал ушёл бы «в никуда», и компилятор
        // подстановку не поймал бы (обе — `[u8; ADDRESS_LEN]`).
        assert_ne!(
            got,
            id.public().hex_hash(),
            "identity-hash адресом НЕ является",
        );
    }

    #[test]
    fn dest_hash_rejects_core_only_identity() {
        // Core-only (64B) identity не bound к ML-DSA ⇒ её `hash()` — не адрес
        // (см. `PublicIdentity::hash` doc). Молча посчитать «что-то» нельзя.
        let id = PrivateIdentity::generate();
        assert!(lxmf_dest_hash_hex(&id.public().to_bytes()).is_err());
    }

    #[test]
    fn roster_records_carry_addressable_dest_hash() {
        // Сквозь store: и owner-, и member-запись отдают готовый адрес.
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
        // Ключевой материал и адрес — разные поля разной длины; их путаница и
        // была дефектом (UI брал identity-hex за адрес).
        assert_eq!(
            info.owner_identity_hex.len(),
            min_identity::HYBRID_PUBLIC_LEN * 2,
        );

        // `roster_create` заводит owner'а членом сам ⇒ ищем именно приглашённого.
        let members = store.roster_list_members(&rid).unwrap();
        let m = members
            .iter()
            .find(|m| m.member_identity == member.public_hybrid_bytes())
            .expect("приглашённый член в списке");
        let dest = lxmf_dest_hash_hex(&m.member_identity).unwrap();
        assert_eq!(dest, lxmf_dest_of(&member));
    }

    #[test]
    fn wire_member_identity_is_core_64_from_either_form() {
        // Приёмная сторона (`min-node::parse_member_identity_hex`) парсит ровно
        // 128 hex; store отдаёт hybrid 4032 — нормализация обязана быть здесь.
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
    //! `OFFLINE-WAIT-NOT-DURABLE`: чтение по ПАРЕ (статус + отметка).
    //!
    //! Отметка `waiting_peer_since_ms` снимается ровно на одном переходе —
    //! hand-off собрался. На терминальных выходах (доставлено, легло на ноду,
    //! умерло) её никто не чистит: лишний UPDATE на каждом успехе стоил бы
    //! дороже, чем условие в одной функции. Значит, статус без отметки лжёт
    //! так же, как отметка без статуса, и обе половины нужны здесь.
    use super::*;
    use min_store::outbox::Status;

    #[test]
    fn a_waiting_row_is_told_apart_from_a_sending_one() {
        // Собственно дефект: обе строки `in_flight`, различает только отметка.
        assert_eq!(map_status(Status::InFlight, None), MsgStatus::Sending);
        assert_eq!(
            map_status(Status::InFlight, Some(1)),
            MsgStatus::WaitingForPeer
        );
        // `pending` — та же пара по ту сторону тика очереди.
        assert_eq!(map_status(Status::Pending, None), MsgStatus::Sending);
        assert_eq!(
            map_status(Status::Pending, Some(1)),
            MsgStatus::WaitingForPeer
        );
    }

    #[test]
    fn a_stale_mark_never_outvotes_a_terminal_status() {
        // Именно этот случай наступает в реальности: письмо ждало адресата,
        // потом доехало, а отметка осталась лежать.
        for terminal in [
            Status::DeliveredPacket,
            Status::DeliveredLxmf,
            Status::StoredOnNode,
            Status::Dead,
        ] {
            assert_eq!(
                map_status(terminal, Some(1)),
                map_status(terminal, None),
                "отметка пережила терминальный статус и перебила его"
            );
        }
    }
}

#[cfg(test)]
// Печать здесь — справка об ИСПОЛНЕНИИ замера (какую ветку прошёл загрузчик),
// а не отладочный след в библиотеке; workspace-линт `print_stdout` снят
// адресно на этот модуль.
#[allow(clippy::print_stdout)]
mod ifac_two_segment_android_path_tests {
    //! Замер к `IFAC-SEGMENT-CHOSEN-AT-RANDOM`: что получает УЗЕЛ на
    //! Android-пути, когда в `config.toml` два IFAC-сегмента.
    //!
    //! Прибор ставится на `NodeApi::load_config_reporting` — ровно ту
    //! функцию, через которую конфиг приходит в `prepare_node` и в
    //! `ble_power_mode`. Вопрос не «падает ли», а «какой конфиг доехал»: она
    //! ловит ЛЮБУЮ ошибку разбора и подменяет её дефолтом, поэтому отказ
    //! `load_or_default` наверх не выходит.
    //!
    //! ⚠️ **Посадка та же, но она больше не молчит.** Развилка
    //! `FFI-CONFIG-ERRORS-SWALLOWED` решена автором 2026-09-01: вариант 3,
    //! «сказать в интерфейсе»; fail-closed отвергнут («отказ запускаться
    //! вовсе — может быть неправильным фиксом»). Поэтому подмена дефолтом
    //! осталась, а третья половина руки требует, чтобы на ТОЙ ЖЕ сцене факт
    //! подмены был виден снаружи — через [`NodeApi::config_fallback`].
    //! Уберут сообщение — рука покраснеет.
    //!
    //! **Замер на `cbfd654`, по 10 запусков на состояние:**
    //!
    //! | состояние | `branch` | `delivered_sections` | `ifac` | прогонов |
    //! |---|---|---|---|---|
    //! | до `validate_ifac` | `Ok`  | 2 | `on` (сегмент выбран монеткой) | 10/10 |
    //! | после              | `Err` | 0 | `off` (весь IFAC снят)         | 10/10 |
    //!
    //! **Контраст с `min-cli` (`main.rs:185`):** там тот же отказ идёт через
    //! `?`, и узел НЕ стартует. Различитель снят контролем на ОДНОМ сегменте —
    //! с одним конфиг проезжает и падение случается позже, на отсутствующей
    //! identity; с двумя падение происходит на конфигурационном гейте. То есть
    //! лечение достигает цели на CLI и не достигает на Android.
    //!
    //! **Почему это не горит:** такой `config.toml` само приложение породить
    //! не может. `android/app/src/main/kotlin/org/min/android/NodeConfig.kt:38-54`
    //! (`toml()`) умеет ровно две секции — `[propagation]` и `[transport]`;
    //! секции `[interface.*]` там нет вовсе (`grep -c 'interface\.'` = 0), а
    //! `write()` (`:57-58`) перезаписывает файл ЦЕЛИКОМ через `writeText`.
    //! Текст заморожен с обеих сторон: `NodeConfigTest.toml_matches_rust_contract`
    //! и `min_node::config::tests::android_writer_toml_parses`. Без root'а
    //! `filesDir` снаружи не правится.
    use super::*;

    /// Сцена: два интерфейса, у обоих IFAC включён.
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

        // Половина 1 — какую ветку выберет загрузчик.
        let raw = min_node::config::Config::load_or_default(&path);
        let branch = if raw.is_err() { "Err" } else { "Ok" };

        // Половина 2 — что РЕАЛЬНО доехало до узла.
        let (delivered, fallback) = NodeApi::load_config_reporting(&path);
        let sections = delivered.interface.len();
        let ifac = if matches!(delivered.resolve_ifac(), Ok(Some(_))) {
            "on"
        } else {
            "off"
        };

        // Справка о сцене — по ТЕКСТУ файла, а не через разбор: `min-ffi` не
        // тянет `toml`, а добавлять зависимость ради замера нельзя. Тот же
        // текст разбирается в две IFAC-секции руками `min-node`
        // (`config::tests::ifac_segments`), здесь фиксируется, что на диск
        // легла именно эта сцена.
        let scene_sections = TWO_IFAC_SEGMENTS.matches("[interface.").count();
        let scene_ifac_material = TWO_IFAC_SEGMENTS.matches("network_name = ").count();
        let on_disk = std::fs::read_to_string(&path).expect("read back");
        let _ = std::fs::remove_file(&path);

        // Половина 3 — виден ли факт подмены снаружи (решение автора,
        // вариант 3). До 2026-09-01 здесь было нечего смотреть.
        let reported = fallback
            .as_ref()
            .map(|f| f.kind.as_str())
            .unwrap_or("<молчит>");

        println!(
            "FFI-ARM branch={branch} delivered_sections={sections} ifac={ifac} \
             reported={reported} \
             scene_sections={scene_sections} scene_ifac_material={scene_ifac_material}"
        );
        assert_eq!(on_disk, TWO_IFAC_SEGMENTS, "на диск легла не та сцена");
        assert_eq!(scene_sections, 2, "сцена обязана нести две секции");
        assert_eq!(
            scene_ifac_material, 2,
            "обе секции обязаны нести IFAC-материал"
        );

        // Односторонне: цепочка утверждается ровно в измеренной посадке
        // `Err` -> дефолт -> IFAC снят. Сделает кто-нибудь `min-ffi`
        // fail-closed (или вернёт `warn`+файл) — рука покраснеет, и посадку
        // придётся менять ГЛЯДЯ на замер, а не молча.
        assert_eq!(
            branch, "Err",
            "два IFAC-сегмента обязаны отвергаться загрузчиком"
        );
        assert_eq!(
            sections, 0,
            "ветка Err подменяет конфиг дефолтом — секций не остаётся"
        );
        assert_eq!(ifac, "off", "измеренная посадка: IFAC снят целиком");
        assert!(
            matches!(delivered.resolve_ifac(), Ok(None)),
            "IFAC-контекст на подменённом дефолте обязан быть None"
        );
        assert_eq!(
            reported, "unsupported",
            "подмена обязана быть названа наружу, а не только в warn!"
        );
        let fallback = fallback.expect("сверено строкой выше");
        assert!(
            fallback.path.contains("min-ffi-two-ifac"),
            "сообщение обязано назвать файл, о котором речь: {}",
            fallback.path
        );
        assert!(
            !fallback.detail.contains("SECRET-"),
            "техническая причина не имеет права нести passphrase: {}",
            fallback.detail
        );
    }

    /// Красная рука варианта 3, целиком по БОЕВОМУ пути: `NodeApi` с этим
    /// файлом в `config_dir`, загрузка боевыми экспортами
    /// (`new` → `load_config`, затем `ble_power_mode`), чтение через
    /// экспортированный `config_fallback`.
    ///
    /// Утверждает ИСПОЛНЕНИЕ перехода, а не отсутствие падения: четыре
    /// состояния, из которых два обязаны различаться, и КОНТРОЛЬ — узел над
    /// валидным конфигом обязан молчать. Без контроля «сказал» неотличимо от
    /// «кричит всегда». До лечения средняя ступень давала `None`, то есть
    /// совпадала с контролем.
    #[test]
    fn the_node_says_out_loud_that_it_ignored_the_config() {
        let broken = scene_dir("broken");
        std::fs::write(broken.join("config.toml"), TWO_IFAC_SEGMENTS).expect("write scene");
        let control = scene_dir("control");
        std::fs::write(control.join("config.toml"), "[transport]\nmode = \"on\"\n")
            .expect("write control");

        let api = NodeApi::new(broken.to_string_lossy().into_owned(), None).expect("NodeApi");
        // Ступень 1 — узел ещё не запускали, а вопрос «применились ли мои
        // настройки» уже имеет ответ.
        let at_construction = api.config_fallback().map(|f| f.kind);
        // Ступень 2 — боевой экспорт, конфиг он перечитывает сам.
        let _ = api.ble_power_mode();
        let after_load = api.config_fallback().map(|f| f.kind);

        // Ступень 3 — пользователь исправил файл, оставил один сегмент.
        std::fs::write(
            broken.join("config.toml"),
            "[interface.wlan0]\nmode = \"full\"\n",
        )
        .expect("fix scene");
        let _ = api.ble_power_mode();
        let after_fix = api.config_fallback().map(|f| f.kind);

        // Контроль — отдельный узел над валидным конфигом.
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
            "узел поднялся на дефолтах и обязан сказать об этом наружу"
        );
        assert_eq!(
            after_load.as_deref(),
            Some("unsupported"),
            "повторная загрузка того же файла обязана давать тот же ответ"
        );
        assert_eq!(
            after_fix, None,
            "исправленный файл обязан снимать сообщение, иначе плашка вечная"
        );
        assert_eq!(
            control_kind, None,
            "контроль: над валидным конфигом прибор обязан молчать"
        );
    }

    /// Каталог сцены. Отдельный на каждое состояние — `NodeApi` держит путь,
    /// а не содержимое, и две сцены в одном каталоге мешали бы друг другу.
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
// Печать здесь — справка об ИСПОЛНЕНИИ различителя (какую ветку вернул
// загрузчик на каждом входе), а не отладочный след в библиотеке;
// workspace-линт `print_stdout` снят адресно на этот модуль.
#[allow(clippy::print_stdout)]
mod config_error_kind_tests {
    //! `NODE-CONFIG-ERRORS-UNTYPED`: может ли ВЫЗЫВАЮЩАЯ сторона отличить
    //! бытовую опечатку в `config.toml` от конфига, который просит
    //! неподдержанного, — по ЗНАЧЕНИЮ ошибки, а не по подстроке в её тексте.
    //!
    //! Различитель нужен РАНЬШЕ развилки `FFI-CONFIG-ERRORS-SWALLOWED`:
    //! fail-closed на всех ошибках сразу упирается в «бытовая опечатка не
    //! должна блокировать запуск узла», а `warn`+default оставляет замеренный
    //! регресс (`ifac_two_segment_android_path_tests`). Развилку эта рука НЕ
    //! решает и посадку НЕ трогает — она показывает ровно то, что решать
    //! теперь есть чем.
    //!
    //! Прибор ставится на `NodeApi::config_error_kind` — ту же функцию, через
    //! которую боевой `load_config_reporting` и печатает `kind` в `warn!`, и
    //! кладёт его в [`ConfigFallback::kind`] для экрана. То есть
    //! рука меряет боевой разбор, а не свою копию `match`.
    use super::*;
    use min_node::config::ConfigError;

    /// Вход 1 — **опечатка**: секция названа `[trasnport]`. Файл валидный
    /// TOML, но `deny_unknown_fields` его отвергает: ровно бытовой промах
    /// пальцами, из-за которого узел стартовать не обязан отказываться.
    const TYPO_SCENE: &str = "[trasnport]\nmode = \"on\"\n";

    /// Вход 2 — **неподдержанное**: два IFAC-сегмента. Ни одной опечатки,
    /// файл разбирается целиком, но просит того, чего узел не умеет
    /// (`Config::validate_ifac`, `3c56ab7`).
    const UNSUPPORTED_SCENE: &str = r#"
[interface.wlan0]
mode = "full"
network_name = "alpha"

[interface.eth0]
mode = "full"
network_name = "bravo"
"#;

    /// Контроль — валидный конфиг. Без него «оба входа дали Err» не отличается
    /// от сломанного прибора (например промах путём: несуществующий путь
    /// `load_or_default` возвращает `Ok(default)`).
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

    /// Прогнать сцену боевым загрузчиком и классифицировать боевым
    /// различителем. `Ok` отдаётся как `"ok"`, чтобы контроль считался тем же
    /// счётчиком, что и отказы.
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

        assert_eq!(
            control, "ok",
            "контроль: валидный конфиг обязан загрузиться"
        );
        assert_eq!(typo, "malformed", "опечатка в файле");
        assert_eq!(
            unsupported, "unsupported",
            "файл просит того, чего узел не умеет"
        );
        assert_ne!(
            typo, unsupported,
            "различителя нет: два разных случая неотличимы на вызывающей стороне"
        );
    }

    /// Различитель обязан работать по ЗНАЧЕНИЮ, а не по тексту. Рука берёт
    /// вариант напрямую: смена формулировки сообщения её не трогает.
    #[test]
    fn discriminator_is_the_variant_not_the_text() {
        let path = write_scene("variant", UNSUPPORTED_SCENE);
        let err = min_node::config::Config::load_or_default(&path)
            .expect_err("два IFAC-сегмента обязаны быть отвергнуты");
        let _ = std::fs::remove_file(&path);

        let matched = matches!(err, ConfigError::Unsupported { .. });
        println!("ARM cfg-kind variant matched={matched}");
        assert!(
            matched,
            "вариант `Unsupported` не достаётся вызывающей стороне: {err}"
        );
    }
}

/// `RELEASE-ABORT-MAKES-CATCH-UNWIND-INERT`: зонд для красной руки барьера
/// `PROD-FFI-PANIC`. Экспорт настоящий (тот же `#[uniffi::export]`, тот же
/// сгенерированный scaffolding), но существует ТОЛЬКО под `cfg(test)` — в
/// cdylib, который уезжает в APK, его нет, и bindgen его не видит.
///
/// Нужен потому, что барьер нельзя доказать чтением: «паника не пересекает
/// границу» — утверждение о поведении, и закрывается оно вызовом, у которого
/// паника внутри, а снаружи — статус.
#[cfg(test)]
#[uniffi::export]
pub fn ffi_panic_barrier_probe() -> u32 {
    panic!("{PANIC_BARRIER_MARKER}");
}

/// Маркер, по которому красная рука узнаёт СВОЮ панику, а не чужую ошибку.
#[cfg(test)]
const PANIC_BARRIER_MARKER: &str = "PROD-FFI-PANIC probe: паника внутри экспорта";

#[cfg(test)]
// Печать здесь — справка об ИСПОЛНЕНИИ перехода (какой код статуса вернула
// граница), а не отладочный след; workspace-линт `print_stdout` снят адресно.
#[allow(clippy::print_stdout)]
mod ffi_panic_barrier_tests {
    //! `RELEASE-ABORT-MAKES-CATCH-UNWIND-INERT`: барьер `PROD-FFI-PANIC`.
    //!
    //! **Что здесь доказывается.** Не «unwind включён» (это утверждение о
    //! конфигурации, и оно ничего не говорит о поведении), а: паника,
    //! случившаяся ВНУТРИ вызова через FFI-границу, наружу уходит статусом,
    //! процесс продолжает жить и досчитывает утверждения после вызова.
    //!
    //! **Почему барьер перечисляющий, а не выборочный.** Обёртку вокруг тела
    //! ставит не человек, а макрос: `#[uniffi::export]` разворачивается в
    //! `::uniffi::rust_call(call_status, || { … })`
    //! (`uniffi_macros-0.32.2/src/export/scaffolding.rs:250`; у async тот же
    //! вызов поллит future, `rustfuture/future.rs:96`), а `rust_call` — это
    //! `panic::catch_unwind` (`uniffi_core-0.32.2/src/ffi/rustcalls.rs:207`).
    //! Экспорт БЕЗ барьера написать нельзя: барьер приходит вместе с
    //! атрибутом. Поэтому здесь не список экспортов (он протухнет к
    //! следующему), а зонд на механизм плюс трипвайр на единственное, чем
    //! этот механизм обесточивается разом, — `panic` в `[profile.release]`.
    //!
    //! **Счётчик рассмотренного (снят командой, в тесте не живёт):**
    //! `grep -c '#\[uniffi::export\]' crates/min-ffi/src/lib.rs` и разбор
    //! блоков дали 7 свободных функций + 85 методов `NodeApi` = 92 экспорта;
    //! у всех 92 обёртка одна и та же и приходит из макроса.
    use super::*;
    use uniffi::RustCallStatusCode;

    /// Красная рука. Утверждает ИСПОЛНЕНИЕ перехода: `reached_after_call`
    /// печатается только если строка после вызова вообще выполнилась, а
    /// `code=2` бывает ровно на панике — успех даёт `0`, `Err` из тела даёт
    /// `1`. До лечения (`panic = "abort"`) этот вызов не возвращался вовсе:
    /// процесс умирал внутри, и печатать было бы некому.
    #[test]
    fn a_panic_inside_an_export_leaves_the_border_as_a_status() {
        let mut status = uniffi::RustCallStatus::default();

        // Тот самый символ, который зовёт Kotlin: сгенерирован макросом для
        // `ffi_panic_barrier_probe`, а не написан здесь руками.
        let returned = uniffi_min_ffi_fn_func_ffi_panic_barrier_probe(&mut status);

        let code = match status.code {
            RustCallStatusCode::Success => 0,
            RustCallStatusCode::Error => 1,
            RustCallStatusCode::UnexpectedError => 2,
            RustCallStatusCode::Cancelled => 3,
        };
        // `error_buf` на этой ветке — сериализованная строка сообщения
        // (`rustcalls.rs:228-240`), владеет ею вызывающий.
        let buf = std::mem::ManuallyDrop::into_inner(status.error_buf);
        let message = String::from_utf8(buf.destroy_into_vec()).expect("сообщение — UTF-8");

        println!(
            "ARM ffi-panic-barrier reached_after_call=1 code={code} returned={returned} \
             marker_in_message={}",
            message.contains(PANIC_BARRIER_MARKER)
        );

        assert_eq!(
            code, 2,
            "паника обязана прийти как UnexpectedError, а не как успех/Err"
        );
        assert!(
            message.contains(PANIC_BARRIER_MARKER),
            "статус несёт чужое сообщение, значит поймана не наша паника: {message}"
        );
        assert_eq!(
            returned, 0,
            "на панике возвращается FfiDefault, а не мусор из недосчитанного тела"
        );
    }

    /// Литерал-трипвайр на единственный рычаг, обесточивающий все 92 барьера
    /// разом. Сторожит ЗНАЧЕНИЕ в `[profile.release]`, а не имя настройки:
    /// вернувший `abort` увидит красное здесь, а не в отладке гибели процесса
    /// на устройстве. Тест читает файл, потому что `cfg!` про профиль
    /// вызывающего ничего не знает — тесты собираются с unwind всегда
    /// (cargo игнорирует `panic` для test-профиля), и любая проверка «изнутри»
    /// ответила бы `unwind` даже при `abort` в файле.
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
            .expect("секция [profile.release] исчезла из манифеста");
        // Секция кончается на следующем заголовке таблицы в начале строки.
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
            "в [profile.release] обязана быть ровно одна строка panic: {panic_lines:?}"
        );
        assert_eq!(
            panic_lines[0], "panic = \"unwind\"",
            "PROD-FFI-PANIC: `abort` обесточивает catch_unwind по всему дереву — \
             и щиты min-ratchet, и барьер UniFFI на каждом из экспортов"
        );
    }
}

/// `PANIC-IN-BACKGROUND-TASK-IS-SILENT`: до фикса `recv_event` не отличала
/// «`stop()` закрыл канал» от «`node_loop` умер сам» — обе давали
/// неотличимый `None`, и вызывающий (Kotlin) висел вечно, ожидая событие,
/// которое никогда не придёт.
///
/// **Почему стенд без сети/identity/транспорта — не подмена предмета.**
/// `recv_event`/`event_channel_closed` работают только с каналами, `state`
/// (`RunState`) и `JoinHandle` — им всё равно, что именно исполняется в
/// заспавненной задаче. Задача здесь держит ровно те клоны `events_tx`/
/// `receipts_tx`, что держал бы настоящий `node_loop` через `EventSink`
/// (`finalize_start`), и роняется по-настоящему (`panic!`, реальный unwind,
/// реальный `JoinError`) — это тот же механизм, тестируемый на минимальном
/// стенде, а не пересказ ожидаемого поведения.
#[cfg(test)]
mod event_channel_closed_tests {
    use super::*;

    /// `NodeApi` без рантайма/identity — годится, только когда `recv_event`
    /// вызывается на runtime'е самого теста (`rt.block_on`), а не через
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

    /// Красная рука. Утверждает ИСПОЛНЕНИЕ перехода: `recv_event` обязана
    /// вернуться (не зависнуть до таймаута) и вернуть `Err`, когда задача на
    /// месте `node_loop` паникует ДО того, как кто-либо позвал `stop()`.
    /// На прежнем коде (`RunState` с keep-alive `events_tx`/`receipts_tx`)
    /// внешний `timeout` истекает — паника задачи никак не закрывает канал,
    /// потому что второй клон каждого sender'а пережидает её в `RunState`.
    #[test]
    fn recv_event_reports_node_loop_death_before_stop() {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .worker_threads(2)
            .build()
            .expect("runtime стенда");

        rt.block_on(async {
            let api = bare_api();

            let (events_tx, events_rx) = mpsc::channel::<CoreEvent>(EVENTS_BUFFER);
            let (receipts_tx, receipts_rx) = mpsc::unbounded_channel::<CoreEvent>();
            let (commands_tx, _commands_rx) = mpsc::channel::<CoreCommand>(COMMANDS_BUFFER);
            let cancel = CancellationToken::new();

            // Стенд-ин для node_loop: держит ровно те клоны, что держал бы
            // настоящий (через `EventSink` в `finalize_start`), и роняется —
            // без сети/identity/транспорта, которые предмету теста не нужны.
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
                    "recv_event зависла — не заметила смерть задачи \
                     (PANIC-IN-BACKGROUND-TASK-IS-SILENT)",
                );

            match result {
                Err(FfiError::Transport(msg)) => {
                    assert!(
                        msg.contains("panicked"),
                        "сообщение обязано называть панику, а не подменять её: {msg}"
                    );
                }
                other => panic!("expected Err(FfiError::Transport(..)) с паникой, got {other:?}"),
            }

            // `state` уже забран `event_channel_closed`: повторный вызов не
            // обязан снова докладывать о той же смерти (иначе Kotlin увидел
            // бы бесконечный поток ошибок вместо одного терминального
            // сигнала) — он либо тихо получает `Ok(None)` (канал закрыт,
            // `state` пуст), либо истекает по таймауту (то же самое, другим
            // прибором).
            let second =
                tokio::time::timeout(std::time::Duration::from_millis(200), api.recv_event()).await;
            assert!(
                !matches!(second, Ok(Err(_))),
                "второй recv_event повторил ошибку вместо Ok(None)/timeout: {second:?}"
            );
        });
    }
}

/// `FFI-OPENS-STORE-BEHIND-NODE`: сторож числа прямых открытий `min_store::Store`
/// в этом файле, минуя `node_loop`/`NodeLoopState`.
///
/// Аудит 2026-09-10 разобрал каждый такой сайт по факту (не по признаку «это
/// write»): пересекается ли он хоть с одним полем `NodeLoopState`, читаемым
/// или записываемым КОНКРЕТНЫМ обработчиком `node.rs` на входящем wire-событии.
/// Пять сайтов (`saved_add`, `saved_delete`, `queue_lxmf_offline`,
/// `queue_group_message_offline`, `queue_roster_post_offline`) исключены
/// безусловно — это уже принятые решения `SEND-WITHOUT-TRANSPORT-NOT-PERSISTED`
/// / `GROUP-CHANNEL-SEND-WITHOUT-TRANSPORT-LOST`: узла может не быть вовсе, и
/// командный путь тогда отказывает ДО записи в БД. Восемь оставшихся write-сайтов
/// (`intro_card_import`, `roster_create`, `roster_accept`, `roster_add_member`,
/// `roster_remove_member`, `roster_delete`, `roster_block_author`,
/// `roster_unblock_author`) проверены по отдельности:
/// - `intro_card_import` пишет `known_destinations` — читают его
///   `offline_target_inner`/`authorize_sync_dest` (`node.rs`), обе берут
///   `store: &min_store::Store` НАПРЯМУЮ, не через `NodeLoopState`.
/// - Все `roster_*`-сайты пишут таблицы `rosters`/`roster_members`/
///   `roster_blocked_authors` — читают их `apply_incoming_roster_leave`,
///   `apply_incoming_roster_remove`, `apply_incoming_roster_join`
///   (`roster_join.rs`) и `prepare_relay_packets` (`node.rs`), и ВСЕ четыре
///   тоже берут `store: &min_store::Store` напрямую в сигнатуре — ни одна не
///   видит `NodeLoopState` вовсе, значит пересекаться с его полем не может по
///   построению.
///
/// `PREKEY-ROTATION` S2 (2026-09-14) added one site, `intro_card_export`. It
/// touches no table, only the own-prekey sidecar next to the database, which
/// the node holds in RAM as a `node_loop` local (not a `NodeLoopState` field):
/// it reads the file when present and creates it only when absent. A running
/// node with a file-backed store has already written the file at boot, so the
/// create branch meets a running node only if that boot save failed — a named
/// residual, not a reason to route through `NodeCommand`.
///
/// Итог: маршрутизация через `NodeCommand` сегодня не нужна НИ ОДНОМУ прямому
/// открытию. Этот тест не переоткрывает тот вывод — он ловит **будущий** сайт,
/// добавленный молча: число ниже меняется ⇒ тест красный ⇒ новый сайт обязан
/// пройти тот же вопрос (пересекается ли он с полем `NodeLoopState`), а не
/// проскочить мимо решения.
#[cfg(test)]
mod store_open_boundary_tests {
    const LIB_RS: &str = include_str!("lib.rs");

    /// Имя этого модуля, буквально — граница, по которой отрезается ЕГО
    /// СОБСТВЕННЫЙ текст перед счётом. Без среза счёт включал бы сам себя:
    /// проза выше и тестовые литералы `the_parser_itself_finds_…` неизбежно
    /// называют искомые подстроки, чтобы описать и проверить разбор.
    const SELF_MARKER: &str = "mod store_open_boundary_tests";

    /// Известное число прямых открытий на 2026-09-14 (PREKEY-ROTATION S2: +1,
    /// `intro_card_export`; 30 на 2026-09-10) (`self.open_store(` +
    /// `min_store::Store::open(`, вне комментариев, вне этого модуля) —
    /// включает саму реализацию `open_store` (один `min_store::Store::open(`
    /// в её теле). Снято прибором (`direct_store_open_site_count_is_pinned`
    /// сам и есть прибор) — 31 из устной прикидки не сошлось с ним же с
    /// первого раза (спутаны два разных grep-паттерна), поправлено по замеру.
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

    /// Продакшен-текст файла БЕЗ этого модуля — см. `SELF_MARKER`.
    fn production_source() -> &'static str {
        match LIB_RS.find(SELF_MARKER) {
            Some(idx) => &LIB_RS[..idx],
            None => LIB_RS,
        }
    }

    /// Считает вхождения вне строк-комментариев (`//...`/`///...`). Не снимает
    /// комментарий, следующий ПОСЛЕ кода на той же строке, — в продакшен-части
    /// файла такого вхождения нет ни у одного сайта (иначе счёт разошёлся бы с
    /// пином и тест ниже это поймал бы).
    fn count_direct_open_calls(src: &str) -> usize {
        src.lines()
            .filter(|line| !line.trim_start().starts_with("//"))
            .map(|line| {
                line.matches("self.open_store(").count()
                    + line.matches("min_store::Store::open(").count()
            })
            .sum()
    }

    /// Сначала прибор, потом замер: разборщик, который не находит НИЧЕГО (или
    /// считает комментарии), сделал бы пин ниже вечно-зелёным вне зависимости
    /// от реального числа сайтов.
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
            "SELF_MARKER не найден в файле — модуль переименован, срез \
             production_source() больше не исключает себя из счёта"
        );
    }

    #[test]
    fn direct_store_open_site_count_is_pinned() {
        let found = count_direct_open_calls(production_source());
        assert_eq!(
            found, KNOWN_DIRECT_STORE_OPEN_SITES,
            "число прямых открытий Store в min-ffi/src/lib.rs изменилось (сейчас {found}, \
             было {KNOWN_DIRECT_STORE_OPEN_SITES}) — новый или удалённый сайт: пройди тот \
             же вопрос, каким закрыт FFI-OPENS-STORE-BEHIND-NODE (пересекается ли он с \
             полем NodeLoopState в обработчике node.rs, а не по признаку «это write»), \
             и обнови эту константу обоснованно, не молча"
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
