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
     */
    fun wipeIdentityFiles(filesDir: File) {
        filesDir.listFiles()?.forEach { f ->
            when {
                f.isFile && (f.name.endsWith(".identity") || f.name.endsWith(".seed")) ->
                    f.delete()
                // per-identity store dir: `<name>/messages.db`
                f.isDirectory && File(f, "messages.db").exists() ->
                    f.deleteRecursively()
            }
        }
    }
}
