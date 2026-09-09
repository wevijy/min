package org.min.android.service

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
 */
class NodeRepository(private val api: NodeApiInterface) : NodeApiInterface by api {

    fun backupExport(
        configDir: String,
        name: String,
        deviceDek: ByteArray,
        passphrase: String,
    ): ByteArray = uniffi.min_ffi.backupExport(configDir, name, deviceDek, passphrase)

    fun backupImportApply(configDir: String, content: BackupContent, force: Boolean) =
        uniffi.min_ffi.backupImportApply(configDir, content, force)

    fun backupImportParse(blob: ByteArray, passphrase: String, mnemonic: String): BackupContent =
        uniffi.min_ffi.backupImportParse(blob, passphrase, mnemonic)

    fun recoveryUnwrapDek(blob: ByteArray, password: String): ByteArray =
        uniffi.min_ffi.recoveryUnwrapDek(blob, password)

    fun recoveryWrapDek(dek: ByteArray, password: String): ByteArray =
        uniffi.min_ffi.recoveryWrapDek(dek, password)
}
