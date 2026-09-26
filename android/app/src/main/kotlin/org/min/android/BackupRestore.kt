// SPDX-License-Identifier: Apache-2.0
package org.min.android

import java.io.File

/**
 * IDEXPORT #3 restore — brick-критичная оркестрация над [LockStore] +
 * файловыми операциями. Без Compose/Keystore/FFI → plain-JVM
 * unit-тестируемо (зеркало [RecoverySession]/[RecoveryGuard]).
 *
 * **🔴 BRICK-критичный порядок (advisor-чекпоинт 2026-05-19):**
 *  - **A** teardown узла (Activity: stop+unbind+resetNode).
 *  - **B′** [clearForRestore] — ОДИН atomic write: `onboarded=false`,
 *    `active=null`, recovery-prefs очищены. (DEK-blob НЕ трогаем —
 *    шаг C перезапишет; старый blob без identity-файлов = не brick.)
 *  - **B** [wipeIdentityFiles] — удалить `*.identity`/`*.seed`/store.
 *  - **C** `IdentityDek.store(content.dek)` — backup-DEK под Keystore.
 *  - **D** `backupImportApply(force=true)` — db→seed→identity-ПОСЛЕДНИМ.
 *  - **E** [finalizeRestore] — ОДИН atomic write: `onboarded=true`,
 *    `active=name`.
 *  - **F** resetNode + onOnboardingComplete (свежий Service+NodeApi).
 *
 * Любой краш в зазорах ⇒ либо «first-install» (онбординг, без brick),
 * либо «полностью восстановлено». Нет окна, где `onboarded=true`
 * указывает на отсутствующие файлы (потому B′ ДО B, E ПОСЛЕ D).
 */
object BackupRestore {

    /**
     * Refuse-предикат: восстановление поверх существующего аккаунта
     * запрещено (нужна явная «Стереть и восстановить»). Намеренно по
     * prefs, НЕ по скану диска: после «B′-затем-краш» повторный restore
     * попадёт на first-install (force=true в D подчистит осиротевший
     * `.identity` от прерванной попытки) — дешевле, чем детектить
     * «брошенный restore».
     */
    fun hasExistingAccount(isOnboarded: Boolean, activeIdentity: String?): Boolean =
        isOnboarded && activeIdentity != null

    /** M2 fingerprint: `9414b06e…9c4a` (как #1-S4) — сверка с записанным. */
    fun fingerprint(destinationHashHex: String): String =
        if (destinationHashHex.length < 12) destinationHashHex
        else "${destinationHashHex.take(8)}…${destinationHashHex.takeLast(4)}"

    /** B′: очистить указатели аккаунта + recovery (один atomic commit). */
    fun clearForRestore(store: LockStore) {
        store.write(
            strings = mapOf(
                MinApp.KEY_ACTIVE_ID to null,
                RecoverySession.KEY_RECOVERY_BLOB to null,
            ),
            bools = mapOf(
                MinApp.KEY_ONBOARDED to false,
                RecoverySession.KEY_RECOVERY_SET to false,
                RecoverySession.KEY_REQUIRES_PASSPHRASE to false,
            ),
        )
    }

    /** E: указать восстановленный аккаунт (один atomic commit). */
    fun finalizeRestore(store: LockStore, name: String) {
        store.write(
            strings = mapOf(MinApp.KEY_ACTIVE_ID to name),
            bools = mapOf(MinApp.KEY_ONBOARDED to true),
        )
    }

    /**
     * B: удалить identity-файлы (`*.identity`, `*.seed`) и per-identity
     * store-каталоги. Вызывать ПОСЛЕ [clearForRestore] и teardown узла.
     *
     * Необратимо. Боевой путь восстановления с 2026-09-01 идёт не сюда, а в
     * [stageForRestore] — см. `RESTORE-WIPES-BEFORE-APPLY-NO-ROLLBACK`.
     */
    fun wipeIdentityFiles(filesDir: File) {
        identityEntries(filesDir).forEach { f ->
            if (f.isDirectory) f.deleteRecursively() else f.delete()
        }
    }

    /** Что уносится восстановлением: `*.identity`, `*.seed`, `<name>/messages.db`. */
    private fun identityEntries(filesDir: File): List<File> =
        filesDir.listFiles().orEmpty().filter { f ->
            when {
                f.name == STAGING_DIR_NAME -> false
                f.isFile -> f.name.endsWith(".identity") || f.name.endsWith(".seed")
                f.isDirectory -> File(f, "messages.db").exists()
                else -> false
            }
        }

    /** Каталог, куда [stageForRestore] уносит прежний аккаунт до применения. */
    const val STAGING_DIR_NAME = ".restore-staging"

    /**
     * Точка отката: перенесённые файлы прежнего аккаунта плюс снимок
     * указателей, которые снял [clearForRestore].
     */
    data class RestorePoint(
        val staging: File,
        val activeIdentity: String?,
        val onboarded: Boolean,
        val recoveryBlob: String?,
        val recoverySet: Boolean,
        val requiresPassphrase: Boolean,
        /** Сколько записей унесено — счётчик рассмотренного, а не «получилось». */
        val staged: Int,
        /** Записи, которые перенести не удалось: откат уже неполон. */
        val failed: List<String>,
    )

    /**
     * `RESTORE-WIPES-BEFORE-APPLY-NO-ROLLBACK` — B′+B одним шагом, но
     * **обратимо**.
     *
     * Прежний порядок стирал прежний аккаунт ([wipeIdentityFiles]) ДО того,
     * как `backupImportApply` хоть раз посмотрел на содержимое backup'а.
     * Падение на шаге C или D (испорченный blob, нет места, отказ Keystore)
     * оставляло пользователя без обоих аккаунтов сразу: старый удалён,
     * новый не записан. Обратимости здесь не было никакой — только
     * `runCatching { … }.isSuccess` и надпись «не удалось».
     *
     * Теперь файлы не удаляются, а переезжают в [STAGING_DIR_NAME] тем же
     * `renameTo` (тот же том ⇒ переименование каталога, не копия — иначе на
     * гигабайтной базе шаг стоил бы времени и места). Успех ⇒
     * [discardRestorePoint], провал ⇒ [rollbackRestore].
     *
     * Порядок B′-до-B сохранён: снимок указателей снимается до
     * [clearForRestore], сам clear — до переноса файлов. Окна, в котором
     * `onboarded=true` указывает на отсутствующие файлы, по-прежнему нет.
     */
    fun stageForRestore(filesDir: File, store: LockStore): RestorePoint {
        val point = RestorePoint(
            staging = File(filesDir, STAGING_DIR_NAME),
            activeIdentity = store.string(MinApp.KEY_ACTIVE_ID),
            onboarded = store.bool(MinApp.KEY_ONBOARDED),
            recoveryBlob = store.string(RecoverySession.KEY_RECOVERY_BLOB),
            recoverySet = store.bool(RecoverySession.KEY_RECOVERY_SET),
            requiresPassphrase = store.bool(RecoverySession.KEY_REQUIRES_PASSPHRASE),
            staged = 0,
            failed = emptyList(),
        )
        // Хвост прерванной попытки — уже не откат ни для чего: его точка
        // отката не пережила процесс. Убираем, иначе он подменит собой новый.
        point.staging.deleteRecursively()
        clearForRestore(store)
        point.staging.mkdirs()

        var staged = 0
        val failed = mutableListOf<String>()
        for (entry in identityEntries(filesDir)) {
            if (entry.renameTo(File(point.staging, entry.name))) {
                staged++
            } else {
                failed += entry.name
            }
        }
        return point.copy(staged = staged, failed = failed)
    }

    /**
     * Откат: вернуть унесённое на место и восстановить указатели.
     *
     * Возвращает `true`, только если на место встало **всё**: частичный
     * откат — это уже другое состояние, и звать его успешным нельзя.
     */
    fun rollbackRestore(filesDir: File, store: LockStore, point: RestorePoint): Boolean {
        var restored = 0
        var total = 0
        for (entry in point.staging.listFiles().orEmpty()) {
            total++
            val target = File(filesDir, entry.name)
            // Полу-записанный новый аккаунт уступает место прежнему: он
            // недействителен по построению — `backupImportApply` не дошёл.
            if (target.exists()) {
                if (target.isDirectory) target.deleteRecursively() else target.delete()
            }
            if (entry.renameTo(target)) restored++
        }
        if (restored == total) point.staging.deleteRecursively()
        store.write(
            strings = mapOf(
                MinApp.KEY_ACTIVE_ID to point.activeIdentity,
                RecoverySession.KEY_RECOVERY_BLOB to point.recoveryBlob,
            ),
            bools = mapOf(
                MinApp.KEY_ONBOARDED to point.onboarded,
                RecoverySession.KEY_RECOVERY_SET to point.recoverySet,
                RecoverySession.KEY_REQUIRES_PASSPHRASE to point.requiresPassphrase,
            ),
        )
        return restored == total && point.failed.isEmpty()
    }

    /** Успешное восстановление: прежний аккаунт больше не нужен. */
    fun discardRestorePoint(point: RestorePoint) {
        point.staging.deleteRecursively()
    }
}
