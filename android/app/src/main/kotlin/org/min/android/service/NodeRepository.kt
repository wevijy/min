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
 * `FFI-CALLS-SCATTERED-INTO-UI`: единственная точка входа UI-слоя к ядру.
 * Оборачивает [NodeApiInterface] через `by`-делегирование (сигнатуры живут в
 * одном месте — у самого uniffi-генератора) и пять свободных recovery/backup-
 * функций, которые FFI экспортирует без привязки к инстансу узла. Экраны и
 * ViewModel'и держат ссылку на [NodeRepository], не на `NodeApi`/
 * `uniffi.min_ffi` напрямую.
 *
 * `KDF-GUARD-RED-AFTER-FACADE-REFACTOR`: пять обёрток ниже сами зовут Argon2id
 * / полный проход по файлам аккаунта, поэтому `withContext(Dispatchers.IO)`
 * стоит здесь, а не только у вызывающих экранов — `BlockingKdfPolicyTest`
 * ищет вызов лексически в том же файле, где он стоит, а после переноса
 * FFI-вызовов сюда этим файлом стал этот.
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
