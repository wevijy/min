// SPDX-License-Identifier: Apache-2.0
//! TASK-568: the app's snapshot of what it keeps of the account outside the
//! store — contacts and their marks — written into the store before an
//! export and read back after a restore, so the backup carries it. Store
//! direct, like drafts: no node state is involved.

use super::*;

#[uniffi::export(async_runtime = "tokio")]
impl NodeApi {
    /// The snapshot under `key`, or `None` (a backup made before TASK-568
    /// has none). `DekLocked` while the app is locked.
    pub async fn account_state_get(
        &self,
        identity: String,
        key: String,
    ) -> Result<Option<Vec<u8>>, FfiError> {
        self.store_direct(&identity, "account_state_get", move |store| {
            store.account_state_get(&key)
        })
        .await
    }

    /// Write the snapshot under `key`, replacing the one there.
    pub async fn account_state_set(
        &self,
        identity: String,
        key: String,
        value: Vec<u8>,
    ) -> Result<(), FfiError> {
        self.store_direct(&identity, "account_state_set", move |store| {
            store.account_state_set(&key, &value, min_store::now_ms())
        })
        .await
    }
}

/// TASK-568: the snapshot under `key` in identity `name`'s store, read with
/// `device_dek` and no node — the restore reads it right after
/// `backup_import_apply_fd`, while it still holds the backup's key. `None`
/// when the store or the snapshot is not there. Blocking: call it off the
/// main thread.
#[uniffi::export]
pub fn account_state_read(
    config_dir: String,
    name: String,
    device_dek: Vec<u8>,
    key: String,
) -> Result<Option<Vec<u8>>, FfiError> {
    let db_path = std::path::PathBuf::from(config_dir)
        .join(name)
        .join("messages.db");
    if !db_path.exists() {
        return Ok(None);
    }
    let dek =
        zeroize::Zeroizing::new(<[u8; 32]>::try_from(device_dek.as_slice()).map_err(|_| {
            FfiError::InvalidArgument("device DEK must be exactly 32 bytes".into())
        })?);
    let store =
        min_store::Store::open(&db_path, Some(*dek)).map_err(|e| FfiError::Store(e.to_string()))?;
    store
        .account_state_get(&key)
        .map_err(|e| FfiError::Store(e.to_string()))
}
