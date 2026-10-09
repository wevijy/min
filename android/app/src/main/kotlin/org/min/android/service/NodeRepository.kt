// SPDX-License-Identifier: Apache-2.0
package org.min.android.service

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import uniffi.min_ffi.BackupContent
import uniffi.min_ffi.NodeApiInterface
import uniffi.min_ffi.backupExport
import uniffi.min_ffi.backupImportApply
import uniffi.min_ffi.backupImportParse
import uniffi.min_ffi.recoveryUnwrapDek
import uniffi.min_ffi.recoveryWrapDek

/**
 * `FFI-CALLS-SCATTERED-INTO-UI`: the single entry point of the UI layer to the core.
 * Wraps [NodeApiInterface] via `by` delegation (the signatures live in
 * one place — in the uniffi generator itself) and five free recovery/backup
 * functions that the FFI exports without binding to a node instance. Screens and
 * ViewModels hold a reference to [NodeRepository], not to `NodeApi`/
 * `uniffi.min_ffi` directly.
 *
 * `KDF-GUARD-RED-AFTER-FACADE-REFACTOR`: the five wrappers below themselves call Argon2id
 * / a full pass over the account's files, so `withContext(Dispatchers.IO)`
 * is here, not only in the calling screens — `BlockingKdfPolicyTest`
 * searches lexically for the call in the same file where it sits, and after the move of the
 * FFI calls here, this file became the one.
 */
class NodeRepository(private val api: NodeApiInterface) : NodeApiInterface by api {

    suspend fun backupExport(
        configDir: String,
        name: String,
        deviceDek: ByteArray,
        passphrase: String,
    ): ByteArray = withContext(Dispatchers.IO) {
        uniffi.min_ffi.backupExport(configDir, name, deviceDek, passphrase)
    }

    suspend fun backupImportApply(configDir: String, content: BackupContent, force: Boolean) =
        withContext(Dispatchers.IO) {
            uniffi.min_ffi.backupImportApply(configDir, content, force)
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
