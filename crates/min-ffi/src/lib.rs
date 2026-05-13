//! `min-ffi` — UniFFI bindings для `min-node`.
//!
//! Phase 1: identity API (sync). Phase 2+: node-loop через async-методы.
//!
//! ## Контракт `config_dir`
//!
//! `config_dir` — **уже app-scoped** путь, переданный caller'ом:
//! - Android: `Context.filesDir.absolutePath` (= `/data/data/<pkg>/files/`).
//! - CLI/desktop: например `~/.config/min`.
//!
//! `min-ffi` НЕ добавляет суффикс `min/` сам. Раскладка файлов:
//! `<config_dir>/<name>.identity` для приватного ключа,
//! `<config_dir>/<name>/messages.db` для SQLite store (Phase 3).
//!
//! Для multi-tenant изоляции caller сам передаёт разные `config_dir`.

use std::path::PathBuf;
use std::sync::Arc;

use min_identity::storage::{load_identity, save_identity, StorageError};
use min_identity::{Destination, PrivateIdentity};

uniffi::setup_scaffolding!();

const IDENTITY_EXT: &str = "identity";
/// Default LXMF aspects для destination_hash в `IdentityInfo`. Совпадает с
/// `min-cli`, Sideband и Nomad-Network (`lxmf/delivery`).
const LXMF_APP: &str = "lxmf";
const LXMF_ASPECTS: &[&str] = &["delivery"];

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

#[derive(Debug, Clone, uniffi::Record)]
pub struct IdentityInfo {
    /// Имя identity (без расширения).
    pub name: String,
    /// SHA-256(public_x25519 || public_ed25519)[..16] — identity hash.
    pub identity_hash_hex: String,
    /// SHA-256 от полного RNS destination-name (lxmf/delivery). 16-байтовый префикс.
    pub destination_hash_hex: String,
    /// 64 байта: `X25519_pub (32) || Ed25519_pub (32)`.
    pub public_key_hex: String,
}

/// Корневой FFI-объект. Хранит app-scoped `config_dir`. Все методы Phase 1 sync.
///
/// В Phase 2 сюда добавится `tokio::Runtime` + state node_loop'а, поэтому хранится
/// как `Arc<Self>` (требование UniFFI для `Object`-методов).
#[derive(uniffi::Object)]
pub struct NodeApi {
    config_dir: PathBuf,
}

#[uniffi::export]
impl NodeApi {
    #[uniffi::constructor]
    pub fn new(config_dir: String) -> Arc<Self> {
        Arc::new(Self {
            config_dir: PathBuf::from(config_dir),
        })
    }

    /// Сгенерировать новый identity и сохранить в `<config_dir>/<name>.identity`
    /// с правами 0600. При существующем файле без `force` — `AlreadyExists`.
    pub fn identity_create(
        &self,
        name: String,
        force: bool,
    ) -> Result<IdentityInfo, FfiError> {
        let path = self.identity_path(&name)?;
        let id = PrivateIdentity::generate();
        save_identity(&path, &id, force)?;
        Ok(build_identity_info(&name, &id))
    }

    /// Загрузить identity по имени. Возвращает `NotFound` если файла нет.
    pub fn identity_load(&self, name: String) -> Result<IdentityInfo, FfiError> {
        let path = self.identity_path(&name)?;
        if !path.exists() {
            return Err(FfiError::NotFound(name));
        }
        let id = load_identity(&path)?;
        Ok(build_identity_info(&name, &id))
    }

    /// Перечислить identity-имена в `config_dir` (файлы `*.identity`).
    /// Corrupt / нечитаемые файлы пропускаются без ошибки — list безопасен.
    pub fn identity_list(&self) -> Result<Vec<String>, FfiError> {
        if !self.config_dir.exists() {
            return Ok(Vec::new());
        }
        let entries = std::fs::read_dir(&self.config_dir)
            .map_err(|e| FfiError::Io(e.to_string()))?;
        let mut names = Vec::new();
        for entry in entries.flatten() {
            let path = entry.path();
            if path.extension().and_then(|s| s.to_str()) != Some(IDENTITY_EXT) {
                continue;
            }
            if let Some(stem) = path.file_stem().and_then(|s| s.to_str()) {
                names.push(stem.to_string());
            }
        }
        names.sort();
        Ok(names)
    }
}

impl NodeApi {
    fn identity_path(&self, name: &str) -> Result<PathBuf, FfiError> {
        if name.is_empty() || name.contains('/') || name.contains('\\') {
            return Err(FfiError::InvalidArgument(format!(
                "identity name must be non-empty and not contain path separators: {name:?}"
            )));
        }
        Ok(self.config_dir.join(format!("{name}.{IDENTITY_EXT}")))
    }
}

fn build_identity_info(name: &str, id: &PrivateIdentity) -> IdentityInfo {
    let pub_id = id.public();
    // unwrap: app + aspects заданы константами, single_input может ошибиться
    // только на пустых aspects. Безопасно для константного входа.
    let dest = Destination::single_input(&pub_id, LXMF_APP, LXMF_ASPECTS)
        .expect("lxmf/delivery destination is constant-valid");
    IdentityInfo {
        name: name.to_string(),
        identity_hash_hex: pub_id.hex_hash(),
        destination_hash_hex: dest.hex_hash(),
        public_key_hex: hex::encode(pub_id.to_bytes()),
    }
}
