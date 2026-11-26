// SPDX-License-Identifier: Apache-2.0
package org.min.android.service

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import uniffi.min_ffi.BackupContent
import uniffi.min_ffi.BackupRestored
import uniffi.min_ffi.BackupWritten
import uniffi.min_ffi.NodeApiInterface
import uniffi.min_ffi.backupExportFd
import uniffi.min_ffi.backupImportApplyFd
import uniffi.min_ffi.backupImportParse
import uniffi.min_ffi.backupReadHead
import uniffi.min_ffi.recoveryUnwrapDek
import uniffi.min_ffi.recoveryWrapDek

/**
 * `FFI-CALLS-SCATTERED-INTO-UI`: the single entry point of the UI layer to the core.
 * Wraps [NodeApiInterface] via `by` delegation (the signatures live in
 * one place — in the uniffi generator itself) and six free recovery/backup
 * functions that the FFI exports without binding to a node instance. Screens and
 * ViewModels hold a reference to [NodeRepository], not to `NodeApi`/
 * `uniffi.min_ffi` directly.
 *
 * `KDF-GUARD-RED-AFTER-FACADE-REFACTOR`: the six wrappers below themselves call Argon2id
 * / a full pass over the account's files, so `withContext(Dispatchers.IO)`
 * is here, not only in the calling screens — `BlockingKdfPolicyTest`
 * searches lexically for the call in the same file where it sits, and after the move of the
 * FFI calls here, this file became the one.
 */
class NodeRepository(private val api: NodeApiInterface) : NodeApiInterface by api {

    /**
     * TASK-338: write the backup to [fd], with the files when [withFiles].
     * Takes ownership of [fd] (`ParcelFileDescriptor.detachFd()`).
     */
    suspend fun backupExportFd(
        configDir: String,
        name: String,
        deviceDek: ByteArray,
        passphrase: String,
        fd: Int,
        withFiles: Boolean,
    ): BackupWritten = withContext(Dispatchers.IO) {
        uniffi.min_ffi.backupExportFd(configDir, name, deviceDek, passphrase, fd, withFiles)
    }

    /** TASK-338: the sealed head of the backup behind [fd]; `null` over [cap]. Takes [fd]. */
    suspend fun backupReadHead(fd: Int, cap: Long): ByteArray? = withContext(Dispatchers.IO) {
        uniffi.min_ffi.backupReadHead(fd, cap.toULong())
    }

    /** TASK-338: restore, then the backup's files from [fd]. Takes [fd]. */
    suspend fun backupImportApplyFd(
        configDir: String,
        content: BackupContent,
        force: Boolean,
        fd: Int,
    ): BackupRestored = withContext(Dispatchers.IO) {
        uniffi.min_ffi.backupImportApplyFd(configDir, content, force, fd)
    }

    /**
     * TASK-568: the snapshot under [key] in the restored store of [name],
     * read with the backup's [deviceDek] right after the apply; `null` when
     * the backup carries none.
     */
    suspend fun accountStateRead(
        configDir: String,
        name: String,
        deviceDek: ByteArray,
        key: String,
    ): ByteArray? = withContext(Dispatchers.IO) {
        uniffi.min_ffi.accountStateRead(configDir, name, deviceDek, key)
    }

    suspend fun backupImportParse(
        blob: ByteArray,
        passphrase: String,
        mnemonic: String,
    ): BackupContent = withContext(Dispatchers.IO) {
        uniffi.min_ffi.backupImportParse(blob, passphrase, mnemonic)
    }

    suspend fun recoveryUnwrapDek(blob: ByteArray, password: String): ByteArray =
        withContext(Dispatchers.IO) {
            uniffi.min_ffi.recoveryUnwrapDek(blob, password)
        }

    suspend fun recoveryWrapDek(dek: ByteArray, password: String): ByteArray =
        withContext(Dispatchers.IO) {
            uniffi.min_ffi.recoveryWrapDek(dek, password)
        }
}
