// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.backup

import android.content.Context
import android.net.Uri
import android.util.Base64
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.runtime.Composable
import androidx.compose.runtime.Stable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.rememberUpdatedState
import androidx.compose.runtime.setValue
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalResources
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.min.android.MainActivity
import org.min.android.MinApp
import org.min.android.R
import org.min.android.di.AppContainer
import org.min.android.recovery.BackupRestore
import org.min.android.security.AppLockVault
import org.min.android.security.IdentityDek
import org.min.android.security.sealedContactPrefs
import org.min.android.service.newerAppNotice
import org.min.android.store.AccountPrefs
import org.min.android.store.AccountSettings
import org.min.android.store.CONTACTS_SNAPSHOT_KEY
import org.min.android.store.ContactStore
import org.min.android.store.SETTINGS_SNAPSHOT_KEY
import timber.log.Timber
import uniffi.min_ffi.BackupContent

/**
 * The restore of a backup file — picker, password and words, the check of
 * the account it holds, and the brick-critical apply ([BackupRestore]).
 * TASK-561/562: one flow for the backup screen, the first onboarding screen
 * and the recovery gate; none of them needs an account to start it.
 */
@Stable
class RestoreFlow internal constructor() {
    /** A restore is running; leaving is blocked meanwhile. */
    var busy by mutableStateOf(false)
        internal set

    internal var pick: () -> Unit = {}

    /** Opens the file picker; the rest of the flow follows in dialogs. */
    fun start() {
        if (!busy) pick()
    }
}

/**
 * Remembers a [RestoreFlow] and draws its dialogs where it is called.
 * [onNote] receives the outcome to show; [onRestored] runs after a restore
 * that applied, once the fresh node is up.
 */
@Composable
internal fun rememberRestoreFlow(
    onNote: (BackupNote) -> Unit,
    onRestored: () -> Unit = {},
): RestoreFlow {
    val ctx = LocalContext.current
    val resources = LocalResources.current
    val app = remember { MinApp.from(ctx) }
    val store = remember { AppLockVault.sharedStore(app.prefs) }
    val scope = rememberCoroutineScope()
    val flow = remember { RestoreFlow() }
    val note by rememberUpdatedState(onNote)
    val restored by rememberUpdatedState(onRestored)

    var importSecret by remember { mutableStateOf(false) }
    var importBlob by remember { mutableStateOf<ByteArray?>(null) }
    // TASK-338: the restore reads the files from the same document again.
    var importUri by remember { mutableStateOf<Uri?>(null) }
    var parsed by remember { mutableStateOf<BackupContent?>(null) }
    // TASK-569: the password that opened the copy becomes the account
    // password here; held only until the restore runs.
    var openedWith by remember { mutableStateOf<String?>(null) }
    var showWipe by remember { mutableStateOf(false) }

    val openLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.OpenDocument(),
    ) { uri: Uri? ->
        if (uri == null) return@rememberLauncherForActivityResult
        scope.launch {
            val head = runCatching {
                val fd = withContext(Dispatchers.IO) {
                    ctx.contentResolver.openFileDescriptor(uri, "r")?.detachFd()
                } ?: error("no input descriptor")
                withContext(Dispatchers.IO) {
                    app.nodeRepository.backupReadHead(fd, backupCapBytes(Runtime.getRuntime().maxMemory()))
                }
            }
            head.onSuccess { blob ->
                if (blob == null) {
                    note(BackupNote(resources.getString(R.string.backup_too_big), failed = true))
                } else {
                    importBlob = blob
                    importUri = uri
                    importSecret = true
                }
            }.onFailure {
                Timber.w(it, "backup head read failed")
                note(BackupNote(resources.getString(newerAppNotice(it, R.string.backup_bad)), failed = true))
            }
        }
    }
    flow.pick = { openLauncher.launch(arrayOf("*/*")) }

    fun runRestore(content: BackupContent) {
        // TASK-190: one restore at a time. The confirm dialog closes at once;
        // a second Proceed would apply `content` after the first run zeroed it.
        if (flow.busy) return
        flow.busy = true
        parsed = null
        val source = importUri
        val password = openedWith
        openedWith = null
        var missing = 0uL
        // TASK-683: why the apply failed, for the note.
        var failure: Throwable? = null
        scope.launchRestore(
            // A: teardown of the node on main (the owner of the bind lifecycle = Activity;
            // unbind/stopService — like onRecoveryLogout, NOT from the IO thread).
            teardown = { (ctx as? MainActivity)?.onRestoreTeardown() },
            apply = { withContext(Dispatchers.IO) {
                // TASK-732: whose settings the phone's prefs hold — the address of
                // the account on the phone, read while its files are still in
                // place. Unreadable counts as another account. Only with the
                // phone's key at hand: without it (a logout) opening the node
                // would make a new key (`IdentityDek.getOrCreate`).
                val keyAtHand = app.prefs.contains(IdentityDek.PREF_DEK_CT) &&
                    app.prefs.contains(IdentityDek.PREF_DEK_IV)
                val former = app.activeIdentity?.takeIf { keyAtHand }?.let { name ->
                    runCatching { app.nodeRepository.identityLoad(name).destinationHashHex }
                        .onFailure { Timber.w(it, "restore: the former account's address unread") }
                        .getOrNull()
                }
                val restoredAddress = content.identity.destinationHashHex
                var contactsRestored = false
                var settingsRestored = false
                // B′+B: clear the pointers (atomic) and MOVE the identity files into
                // staging, rather than delete — `RESTORE-WIPES-BEFORE-APPLY-NO-ROLLBACK`.
                // TASK-546: pointers the disk refused to clear stop the restore
                // before a file moves; the account stays as it was.
                val point = runCatching { BackupRestore.stageForRestore(app.filesDir, store) }
                    .onFailure { Timber.w(it, "restore: not staged") }
                    .getOrElse { return@withContext false }
                // The former DEK is part of the rollback point: step C overwrites it,
                // and without it the returned files of the former account cannot be
                // decrypted (SEC-1). `clearForRestore` does not touch the DEK keys,
                // so it is read here, already after staging.
                val previousDek = runCatching { IdentityDek.load(ctx) }.getOrNull()
                // KEY-MATERIAL-NOT-ZEROED-ON-KOTLIN-SIDE: previousDek and
                // content.{dek,entropy,db} are used only inside this
                // block (the last reader is the rollback in onFailure) — zero
                // all four at once afterwards, rather than relying on `parsed = null`
                // (that only drops the reference to content; the GC does not touch the bytes).
                try {
                    runCatching {
                        // C: backup DEK under the live Keystore master (handoff).
                        IdentityDek.store(ctx, content.dek)
                        // D: write the identity (db→seed→identity LAST), the
                        // files streamed from the document before it (TASK-338).
                        val fd = source?.let { ctx.contentResolver.openFileDescriptor(it, "r")?.detachFd() }
                            ?: error("the backup document is gone")
                        missing = app.nodeRepository.backupImportApplyFd(
                            app.filesDir.absolutePath,
                            content,
                            true,
                            fd,
                        ).missing
                        // TASK-568: the address book the backup carries, read while
                        // the backup's key is still at hand. Not fatal: a backup made
                        // before it has none, and the account is worth more.
                        val book = runCatching {
                            app.nodeRepository.accountStateRead(
                                app.filesDir.absolutePath,
                                content.name,
                                content.dek,
                                CONTACTS_SNAPSHOT_KEY,
                            )
                        }.onFailure { Timber.w(it, "restore: the contacts snapshot unreadable") }.getOrNull()
                        // TASK-746: the account's settings, the same way; a backup
                        // made before carries none, and the phone keeps its own.
                        val settings = runCatching {
                            app.nodeRepository.accountStateRead(
                                app.filesDir.absolutePath,
                                content.name,
                                content.dek,
                                SETTINGS_SNAPSHOT_KEY,
                            )
                        }.onFailure { Timber.w(it, "restore: the settings snapshot unreadable") }.getOrNull()
                        // TASK-569: the backup's password becomes the account password
                        // (sealed while the backup's key is at hand). Not fatal: without
                        // it the account simply has none yet, as before.
                        val sealed = password?.let { pw ->
                            runCatching { app.nodeRepository.recoveryWrapDek(content.dek, pw) }
                                .onFailure { Timber.w(it, "restore: the account password not sealed") }
                                .getOrNull()?.let { Base64.encodeToString(it, Base64.NO_WRAP) }
                        }
                        // E: point to the restored account (atomic).
                        BackupRestore.finalizeRestore(store, content.name, sealed)
                        // TASK-732: the book counts as put in place only when it
                        // applied; a cut one leaves the old account's book.
                        book?.let {
                            contactsRestored = ContactStore(sealedContactPrefs(app.getSharedPreferences(MinApp.PREFS, Context.MODE_PRIVATE)))
                                .restoreSnapshot(it) != null
                        }
                        // TASK-746: only settings that applied count as put in place.
                        settings?.let {
                            settingsRestored = AccountSettings.restoreSnapshot(it, app.prefs, sealedContactPrefs(app.prefs)) != null
                        }
                    }.onSuccess {
                        BackupRestore.discardRestorePoint(point)
                        // TASK-732: the settings of another account do not carry
                        // over; here, past every step a rollback would undo.
                        val dropped = AccountPrefs.afterRestore(
                            app.prefs.all.keys.toSet(), store, former, restoredAddress, contactsRestored,
                            settingsRestored,
                        )
                        if (!dropped) Timber.w("restore: the former account's settings not dropped")
                    }.onFailure {
                        failure = it
                        // C or D failed ⇒ there is no new account. Return the former one.
                        previousDek?.let { dek -> runCatching { IdentityDek.store(ctx, dek) } }
                        BackupRestore.rollbackRestore(app.filesDir, store, point)
                    }.isSuccess
                } finally {
                    previousDek?.fill(0)
                    content.dek.fill(0)
                    content.entropy.fill(0)
                    content.db.fill(0)
                }
            } },
        ) { ok ->
            flow.busy = false
            if (ok) {
                // F: fresh Service+NodeApi (getOrCreate will load the backup DEK).
                app.resetNode()
                // TASK-730: the models still hold the chats of the account replaced.
                AppContainer.accountSwapped()
                (ctx as? MainActivity)?.onOnboardingComplete()
                note(
                    BackupNote(
                        if (missing == 0uL) {
                            resources.getString(R.string.backup_restored)
                        } else {
                            resources.getString(R.string.backup_restored_missing, missing.toInt())
                        },
                        failed = false,
                    ),
                )
                restored()
            } else {
                // The rollback returned the former account and pointers, but the node was already
                // stopped by step A — start it again, otherwise the "failure" looks like
                // a loss of an account that no longer exists.
                app.resetNode()
                (ctx as? MainActivity)?.onOnboardingComplete()
                note(BackupNote(resources.getString(newerAppNotice(failure, R.string.backup_restore_fail)), failed = true))
            }
        }
    }

    importBlob?.takeIf { importSecret }?.let { blob ->
        RestoreSecretHost(
            parse = { pass, words ->
                withContext(Dispatchers.IO) { app.nodeRepository.backupImportParse(blob, pass, words) }
                    .also { openedWith = pass }
            },
            onParsed = {
                importSecret = false
                parsed = it
            },
            onCancel = { importSecret = false; importBlob = null },
        )
    }

    parsed?.let { content ->
        val exists = BackupRestore.hasExistingAccount(app.isOnboarded, app.activeIdentity)
        RestoreConfirmDialog(
            name = content.name,
            fingerprint = BackupRestore.fingerprint(content.identity.destinationHashHex),
            existing = exists,
            onProceed = { if (exists) showWipe = true else runRestore(content) },
            onDismiss = { parsed = null; openedWith = null },
        )
    }

    if (showWipe) {
        val content = parsed
        WipeConfirmDialog(
            onConfirm = {
                showWipe = false
                content?.let { runRestore(it) }
            },
            onDismiss = { showWipe = false },
        )
    }
    return flow
}
