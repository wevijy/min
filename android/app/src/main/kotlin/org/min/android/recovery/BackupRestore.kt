// SPDX-License-Identifier: Apache-2.0
package org.min.android.recovery

import java.io.File
import org.min.android.MinApp
import org.min.android.security.LockStore
import org.min.android.security.PrefsWriteFailed

/**
 * IDEXPORT #3 restore — brick-critical orchestration over [LockStore] +
 * file operations. No Compose / Keystore / FFI → plain JVM,
 * unit-testable (a mirror of [RecoverySession] / [RecoveryGuard]).
 *
 * **🔴 BRICK-critical order (advisor checkpoint 2026-05-19):**
 *  - **A** teardown of the node (Activity: stop+unbind+resetNode).
 *  - **B′** [clearForRestore] — ONE atomic write: `onboarded=false`,
 *    `active=null`, recovery prefs cleared. (The DEK blob is NOT touched —
 *    step C overwrites it; an old blob without identity files is not a brick.)
 *  - **B** [wipeIdentityFiles] — delete `*.identity` / `*.seed` / store.
 *  - **C** `IdentityDek.store(content.dek)` — the backup DEK under Keystore.
 *  - **D** `backupImportApply(force=true)` — db → seed → identity LAST.
 *  - **E** [finalizeRestore] — ONE atomic write: `onboarded=true`,
 *    `active=name`.
 *  - **F** resetNode + onOnboardingComplete (a fresh Service+NodeApi).
 *
 * Any crash in the gaps ⇒ either "first install" (onboarding, no brick),
 * or "fully restored". There is no window in which `onboarded=true`
 * points at missing files (hence B′ BEFORE B, E AFTER D).
 */
object BackupRestore {

    /**
     * Refuse predicate: restoring over an existing account is forbidden (an explicit
     * "Wipe and restore" is needed). Deliberately based on prefs, NOT on a disk scan: after
     * "B′ then crash" a repeated restore lands on first install (force=true in D cleans up the
     * orphaned `.identity` of the interrupted attempt) — cheaper than detecting an
     * "abandoned restore".
     */
    fun hasExistingAccount(isOnboarded: Boolean, activeIdentity: String?): Boolean =
        isOnboarded && activeIdentity != null

    /** M2 fingerprint: `9414b06e…9c4a` (as in #1-S4) — checked against the recorded one. */
    fun fingerprint(destinationHashHex: String): String =
        if (destinationHashHex.length < 12) destinationHashHex
        else "${destinationHashHex.take(8)}…${destinationHashHex.takeLast(4)}"

    /** B′: clear the account pointers + recovery (one atomic commit). */
    fun clearForRestore(store: LockStore) {
        // TASK-546: a refused clear stops the restore before a file moves.
        val written = store.write(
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
        if (!written) throw PrefsWriteFailed("restore: account pointers cleared")
    }

    /**
     * E: point to the restored account (one atomic commit). TASK-546: a
     * refused write throws, so the restore rolls back instead of saying
     * "restored" over pointers that still name no account.
     *
     * TASK-569: [accountPassword] is the restored key sealed under the
     * backup's password (FFI `recovery_wrap_dek`, base64): one account
     * password, so the one that opened the copy signs in here after a logout.
     * `null` leaves the account without one, as [clearForRestore] left it.
     */
    fun finalizeRestore(store: LockStore, name: String, accountPassword: String? = null) {
        val written = store.write(
            strings = buildMap {
                put(MinApp.KEY_ACTIVE_ID, name)
                accountPassword?.let { put(RecoverySession.KEY_RECOVERY_BLOB, it) }
            },
            bools = buildMap {
                put(MinApp.KEY_ONBOARDED, true)
                if (accountPassword != null) put(RecoverySession.KEY_RECOVERY_SET, true)
            },
        )
        if (!written) throw PrefsWriteFailed("restore: the restored account pointed at")
    }

    /**
     * B: delete the identity files (`*.identity`, `*.seed`) and the per-identity
     * store directories. Call AFTER [clearForRestore] and the node teardown.
     *
     * Irreversible. The production restore path since 2026-09-01 does not go here but into
     * [stageForRestore] — see `RESTORE-WIPES-BEFORE-APPLY-NO-ROLLBACK`.
     */
    fun wipeIdentityFiles(filesDir: File) {
        identityEntries(filesDir).forEach { f ->
            if (f.isDirectory) f.deleteRecursively() else f.delete()
        }
    }

    /**
     * What the restore takes away: an account directory (`<id>/`, or a
     * restore's `<id>.restoring` / `.replaced` / `.discarded`; builds before
     * TASK-755 named them `<name>/` and `<stem>.*`) holding any
     * of [ACCOUNT_FILES], and the `*.identity` / `*.seed` an account on the
     * layout before TASK-699 kept in [filesDir]. TASK-699 review: any of
     * them, because a move into the account directory cut after the seed
     * leaves the seed alone there, its key still in [filesDir].
     */
    private fun identityEntries(filesDir: File): List<File> =
        filesDir.listFiles().orEmpty().filter { f ->
            when {
                f.name == STAGING_DIR_NAME -> false
                f.isFile -> f.name.endsWith(IDENTITY_EXT) || f.name.endsWith(".seed")
                f.isDirectory -> ACCOUNT_FILES.any { File(f, it).exists() }
                else -> false
            }
        }

    /**
     * TASK-699: Rust's `ACCOUNT_IDENTITY_FILE` — the identity key inside the
     * account directory (`<id>/` since TASK-755). A JVM test compares the two.
     */
    const val ACCOUNT_IDENTITY_FILE = "account.identity"

    /** TASK-699: Rust's `ACCOUNT_SEED_FILE`, the sealed seed beside the key. */
    const val ACCOUNT_SEED_FILE = "account.seed"

    /**
     * TASK-755: Rust's `ACCOUNT_NAME_FILE`, the account's nickname, sealed:
     * the account directory is named by a random id, not by the name.
     */
    const val ACCOUNT_NAME_FILE = "account.name"

    /**
     * Any of these in a directory makes it an account's. TASK-755: the
     * nickname too, which an account holds from its first write.
     */
    private val ACCOUNT_FILES =
        listOf("messages.db", ACCOUNT_IDENTITY_FILE, ACCOUNT_SEED_FILE, ACCOUNT_NAME_FILE)
    private const val IDENTITY_EXT = ".identity"

    /**
     * Whether any identity file exists in [filesDir]: an account directory's
     * [ACCOUNT_IDENTITY_FILE] or, on the layout before TASK-699 (the first
     * start after the upgrade moves it), a `*.identity` in [filesDir]
     * itself. The DEK brick guard asks this.
     */
    fun identityFilesPresent(filesDir: File): Boolean =
        filesDir.listFiles().orEmpty().any { f ->
            (f.isFile && f.name.endsWith(IDENTITY_EXT)) ||
                (f.isDirectory && File(f, ACCOUNT_IDENTITY_FILE).isFile)
        }

    /** The directory where [stageForRestore] moves the previous account before the apply. */
    const val STAGING_DIR_NAME = ".restore-staging"

    /**
     * The restore point: the moved files of the previous account plus the snapshot
     * of the pointers taken by [clearForRestore].
     */
    data class RestorePoint(
        val staging: File,
        val activeIdentity: String?,
        val onboarded: Boolean,
        val recoveryBlob: String?,
        val recoverySet: Boolean,
        val requiresPassphrase: Boolean,
        /** How many records were moved — a count of what was examined, not of "it worked". */
        val staged: Int,
        /** Records that could not be moved: the rollback is already incomplete. */
        val failed: List<String>,
    )

    /**
     * `RESTORE-WIPES-BEFORE-APPLY-NO-ROLLBACK` — B′+B in one step, but
     * **reversible**.
     *
     * The former order erased the previous account ([wipeIdentityFiles]) BEFORE
     * `backupImportApply` had looked at the backup's content even once.
     * A failure at step C or D (a damaged blob, no space, a Keystore refusal)
     * left the user without both accounts at once: the old one deleted,
     * the new one not written. There was no reversibility at all — only
     * `runCatching { … }.isSuccess` and the message "failed".
     *
     * Now the files are not deleted but moved to [STAGING_DIR_NAME] by the same
     * `renameTo` (the same volume ⇒ a directory rename, not a copy — otherwise on a
     * gigabyte database the step would cost time and space). Success ⇒
     * [discardRestorePoint], failure ⇒ [rollbackRestore].
     *
     * The order B′-before-B is kept: the pointer snapshot is taken before
     * [clearForRestore], and the clear itself happens before the files are moved. There is still
     * no window in which `onboarded=true` points at missing files.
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
        // The tail of an interrupted attempt is no longer a rollback for anything: its restore
        // point did not survive the process. We remove it, otherwise it would replace the new one.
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
     * Rollback: put the moved items back in place and restore the pointers.
     *
     * Returns `true` only if **everything** went back in place: a partial
     * rollback is already another state, and it cannot be called a success.
     */
    fun rollbackRestore(filesDir: File, store: LockStore, point: RestorePoint): Boolean {
        // TASK-699 review: what the failed restore made goes first, under any
        // name. The new account lives in `<name>/`, and an old one on the
        // earlier layout (its key in [filesDir], no `<name>/` staged) would
        // come back shadowed by it. What failed to stage is the old account's
        // and stays.
        identityEntries(filesDir).filter { it.name !in point.failed }.forEach { f ->
            if (f.isDirectory) f.deleteRecursively() else f.delete()
        }
        var restored = 0
        var total = 0
        for (entry in point.staging.listFiles().orEmpty()) {
            total++
            val target = File(filesDir, entry.name)
            // The half-written new account gives way to the previous one: it is
            // invalid by construction — `backupImportApply` did not get that far.
            if (target.exists()) {
                if (target.isDirectory) target.deleteRecursively() else target.delete()
            }
            if (entry.renameTo(target)) restored++
        }
        if (restored == total) point.staging.deleteRecursively()
        // TASK-546: pointers the disk refused are no full rollback either.
        val written = store.write(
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
        return restored == total && point.failed.isEmpty() && written
    }

    /** A successful restore: the previous account is no longer needed. */
    fun discardRestorePoint(point: RestorePoint) {
        point.staging.deleteRecursively()
    }
}
