// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.backup

import androidx.compose.ui.semantics.Role
import androidx.compose.foundation.selection.toggleable
import org.min.android.ui.components.FieldError
import android.content.ContentResolver
import org.min.android.ui.theme.MinSpacing
import android.content.Context
import android.content.Intent
import android.net.Uri
import android.os.ParcelFileDescriptor
import android.provider.DocumentsContract
import android.text.format.Formatter
import androidx.activity.compose.BackHandler
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.annotation.StringRes
import androidx.compose.foundation.background
import org.min.android.ui.theme.MinShapes
import org.min.android.ui.components.SecretField
import org.min.android.ui.components.Trailing
import org.min.android.ui.components.SettingsRow
import org.min.android.ui.components.SettingsGroup
import org.min.android.ui.components.MinIcons
import androidx.compose.ui.draw.clip
import androidx.compose.material3.Icon
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Checkbox
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalResources
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.LiveRegionMode
import androidx.compose.ui.semantics.liveRegion
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.unit.dp
import androidx.core.content.FileProvider
import java.io.File
import kotlin.coroutines.cancellation.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.min.android.MinApp
import org.min.android.ui.onboarding.PhraseCheckFlag
import androidx.lifecycle.compose.LifecycleResumeEffect
import org.min.android.di.AppContainer
import org.min.android.R
import org.min.android.recovery.BackupPasswordPolicy
import org.min.android.recovery.BackupRestore
import org.min.android.recovery.RecoverySession
import org.min.android.ui.recovery.RecoveryStep
import org.min.android.ui.recovery.saveAccountPassword
import org.min.android.security.AppLockVault
import org.min.android.security.IdentityDek
import org.min.android.security.sealedContactPrefs
import org.min.android.service.newerAppNotice
import org.min.android.store.AccountSettings
import org.min.android.store.CONTACTS_SNAPSHOT_KEY
import org.min.android.store.SETTINGS_SNAPSHOT_KEY
import org.min.android.store.ContactStore
import org.min.android.ui.components.DialogGhostButton
import org.min.android.ui.components.DialogPrimaryButton
import org.min.android.ui.components.MinDialog
import org.min.android.ui.components.ScreenHeader
import org.min.android.ui.settings.Setting
import org.min.android.ui.settings.settingTag
import org.min.android.ui.takeWithoutSplitting
import org.min.android.ui.theme.minColors
import timber.log.Timber

/**
 * `BACKUP-IMPORT-CAP-EXCEEDS-DEVICE-MEMORY` — the ceiling on a readable backup file
 * is derived from the process heap, not from a literal.
 *
 * The former ceiling was a flat 256 MiB. The heap of an Android app without
 * `largeHeap` is on the order of 128–512 MiB (and less on older devices), and the read path
 * keeps the file in memory more than once: a growing buffer
 * [java.io.ByteArrayOutputStream] doubles (up to 2× at the moment of copying)
 * and `toByteArray()` makes a third copy, after which the array goes to
 * `backupImportParse` next to the parsed `BackupContent`. So a file of
 * a quarter of a gigabyte killed the process with `OutOfMemoryError` long before
 * the ceiling triggered — the "refuse on excess" path never happened.
 *
 * [BACKUP_HEAP_DIVISOR] is not a measurement but a built-in margin: the multiplier of peak
 * copies on the read path is not measured (plain JVM cannot take it), so the divisor
 * is taken with a margin above the three copies visible in the code. It is closed by a
 * measurement via `Debug.getNativeHeapAllocatedSize()` / a heap dump on a device, when
 * such a run appears; until then the value is stated as an estimate.
 *
 * TASK-338: the ceiling now bounds only the sealed head (the database),
 * which the core reads off the descriptor at its declared length
 * (`backupReadHead`); the files after it stream to disk and never count.
 */
internal const val BACKUP_HEAP_DIVISOR = 8L

/** Upper bound: no backup is larger than this, even on a "fat" heap. */
internal const val BACKUP_CAP_CEILING_BYTES = 64L * 1024 * 1024

/** Lower bound: even on the leanest heap, restore must still go through. */
internal const val BACKUP_CAP_FLOOR_BYTES = 4L * 1024 * 1024

/** Ceiling for this heap. [maxHeapBytes] = `Runtime.getRuntime().maxMemory()`. */
internal fun backupCapBytes(maxHeapBytes: Long): Long =
    (maxHeapBytes / BACKUP_HEAP_DIVISOR)
        .coerceIn(BACKUP_CAP_FLOOR_BYTES, BACKUP_CAP_CEILING_BYTES)

/**
 * IDEXPORT #3-S3 — backup screen. **Export:** a mandatory
 * acknowledgement (incl. "the password is unrecoverable") + (if a
 * recovery password #1 is set) a check of it before the file is handed out →
 * backup password per the policy → SAF file. **Import:** SAF file → password AND
 * words (both mandatory) → M2 fingerprint check →
 * refuse if an account already exists (only an explicit "Erase and restore"
 * with double confirmation). The brick-critical sequence —
 * [BackupRestore] (advisor checkpoint).
 */
@Composable
fun BackupSettingsScreen(
    onBack: () -> Unit,
    /** TASK-720: the phrase and the account password open from here, one screen for a move. */
    onOpenPhrase: () -> Unit = {},
    onOpenPassword: () -> Unit = {},
) {
    val ctx = LocalContext.current
    val resources = LocalResources.current
    val app = remember { MinApp.from(ctx) }
    val session = remember { app.recoverySession }
    val store = remember { AppLockVault.sharedStore(app.prefs) }
    val scope = rememberCoroutineScope()

    var busy by remember { mutableStateOf(false) }
    var note by remember { mutableStateOf<BackupNote?>(null) }

    // ── Export pipeline state ──
    // exportMode is fixed on tapping the row ("save" OR "share");
    // the ACK/RECOVERY/PASS dialogs do not know about the mode — after PASS produce() itself
    // branches. Surgical: one pipeline, two terminal branches.
    var exportStage by remember { mutableStateOf(ExportStage.IDLE) }
    // TASK-569: the secret the export was confirmed with, held until a new
    // account password is saved under it.
    var proven by remember { mutableStateOf("") }
    var exportMode by remember { mutableStateOf(ExportMode.SAVE) }
    // TASK-338: the backup streams into the chosen file, so the passphrase
    // waits for the picker instead of a finished backup in memory.
    var exportPass by remember { mutableStateOf<String?>(null) }
    var withFiles by remember { mutableStateOf(true) }
    var filesBytes by remember { mutableStateOf<Long?>(null) }
    LaunchedEffect(Unit) {
        val identity = app.activeIdentity ?: return@LaunchedEffect
        filesBytes = withContext(Dispatchers.IO) {
            runCatching { app.nodeRepository.filesUsage(identity, app.fileLimitsStore.limits) }
                .onFailure { Timber.w(it, "filesUsage failed") }
                .getOrNull()?.held?.bytes?.toLong()
        }
    }

    /** Write the backup to [fd] (taken); the DEK is zeroed as soon as it is used. */
    suspend fun writeBackup(fd: Int, passphrase: String) = withContext(Dispatchers.IO) {
        val dek = IdentityDek.load(ctx) ?: run {
            ParcelFileDescriptor.adoptFd(fd).close()
            error("no device DEK")
        }
        // KEY-MATERIAL-NOT-ZEROED-ON-KOTLIN-SIDE: synchronous FFI call, safe
        // to zero immediately afterwards.
        try {
            val identity = app.activeIdentity ?: error("no active identity")
            // TASK-568: the address book lives in prefs, outside the store the
            // backup carries; its snapshot goes into the store first. A failure
            // fails the export: a backup without the contacts is the bug.
            app.nodeRepository.accountStateSet(
                identity,
                CONTACTS_SNAPSHOT_KEY,
                ContactStore(sealedContactPrefs(app.getSharedPreferences(MinApp.PREFS, Context.MODE_PRIVATE)))
                    .snapshot(),
            )
            // TASK-746: so do the account's settings, the same way.
            app.nodeRepository.accountStateSet(
                identity,
                SETTINGS_SNAPSHOT_KEY,
                AccountSettings.snapshot(app.prefs, sealedContactPrefs(app.prefs)),
            )
            app.nodeRepository.backupExportFd(
                app.filesDir.absolutePath,
                identity,
                dek,
                passphrase,
                fd,
                withFiles,
            )
        } finally {
            dek.fill(0)
        }
    }

    // TASK-567: a save the lock cut short is told here, after the PIN.
    LaunchedEffect(Unit) {
        if (app.backupSaveWatch.takeLost()) {
            note = BackupNote(resources.getString(R.string.backup_not_saved_locked), failed = true)
        }
    }

    val saveLauncher = rememberLauncherForActivityResult(CreateBackupDocument()) { pick: SavePick ->
        app.backupSaveWatch.taken()
        val passphrase = exportPass
        exportPass = null
        val uri = pick.uri
        val answer = saveAnswer(
            hasFile = uri != null,
            ok = pick.ok,
            hasPassphrase = passphrase != null,
            locked = AppLockVault.real(app.prefs).isEnabled() && !AppContainer.unlocked.value,
        )
        when (answer) {
            SaveAnswer.CANCELLED, SaveAnswer.NO_FILE -> {
                // TASK-567: a cancel is silent; an OK without a file is a save that did not happen.
                // The line proves the picker's answer reached this screen, which a relock can prevent.
                Timber.w("backup save callback got no file ok=%b", pick.ok)
                if (answer == SaveAnswer.NO_FILE) {
                    note = BackupNote(resources.getString(R.string.backup_not_saved), failed = true)
                }
                return@rememberLauncherForActivityResult
            }
            SaveAnswer.NO_PASSPHRASE -> {
                // TASK-190: the screen was recreated while the picker was open and
                // the passphrase it held is gone; say so, and remove the empty
                // file the picker has already created.
                discardDocument(ctx.contentResolver, uri!!)
                note = BackupNote(resources.getString(R.string.backup_export_fail), failed = true)
                return@rememberLauncherForActivityResult
            }
            SaveAnswer.UNDER_LOCK -> {
                // TASK-567: the picker stayed open past the relock grace or the
                // screen went off; the PIN screen is about to replace this one,
                // so the empty file goes and the next backup screen says so.
                Timber.w("backup save answer came under the lock; nothing written")
                discardDocument(ctx.contentResolver, uri!!)
                app.backupSaveWatch.mark()
                return@rememberLauncherForActivityResult
            }
            SaveAnswer.WRITE -> Unit
        }
        // WRITE: [saveAnswer] has seen both.
        if (uri == null || passphrase == null) return@rememberLauncherForActivityResult
        busy = true
        scope.launch {
            val written = runCatching {
                // TASK-567: the core gets a duplicate, and the descriptor the
                // provider gave is closed here, not detached — a detached one
                // tells the provider nothing, and the picker then shows 0 B.
                val pfd = withContext(Dispatchers.IO) {
                    ctx.contentResolver.openFileDescriptor(uri, "wt")
                } ?: error("no output descriptor")
                val bytes = pfd.use { writeBackup(it.dup().detachFd(), passphrase).bytes.toLong() }
                backupSaveVerdict(bytes, withContext(Dispatchers.IO) { documentSize(ctx.contentResolver, uri) })
            }
            busy = false
            written.onSuccess { verdict ->
                note = when (verdict) {
                    is BackupSaveVerdict.Saved -> BackupNote(
                        resources.getString(R.string.backup_saved_size, Formatter.formatShortFileSize(ctx, verdict.bytes)),
                        failed = false,
                    )
                    BackupSaveVerdict.NotSaved -> {
                        Timber.w("backup export left a short document")
                        discardDocument(ctx.contentResolver, uri)
                        BackupNote(resources.getString(R.string.backup_not_saved), failed = true)
                    }
                }
            }
                .onFailure {
                    Timber.w(it, "backup export write failed")
                    // TASK-190: a half-written backup file is worse than none.
                    discardDocument(ctx.contentResolver, uri)
                    // TASK-567: cancelled because the PIN screen replaced this
                    // one; the note below goes with it, the next screen says it.
                    if (it is CancellationException) app.backupSaveWatch.mark()
                    note = BackupNote(resources.getString(newerAppNotice(it, R.string.backup_export_fail)), failed = true)
                }
        }
    }

    // MSGR-IDEXPORT share-file: best-effort cleanup on leaving the screen.
    // cache/backups/ — privacy boundary: the chooser app has already received a
    // copy (irreversible), but the local shadow must live at a minimum.
    DisposableEffect(Unit) {
        onDispose {
            runCatching {
                File(ctx.cacheDir, "backups").listFiles()?.forEach { it.delete() }
            }
        }
    }

    fun shareViaProvider(file: File) {
        runCatching {
            val uri = FileProvider.getUriForFile(
                ctx,
                "${ctx.packageName}.fileprovider",
                file,
            )
            val send = Intent(Intent.ACTION_SEND).apply {
                type = "application/octet-stream"
                putExtra(Intent.EXTRA_STREAM, uri)
                addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
            }
            ctx.startActivity(
                Intent.createChooser(send, resources.getString(R.string.backup_share_chooser))
                    .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK),
            )
        }.onFailure { note = BackupNote(resources.getString(R.string.backup_share_fail), failed = true) }
    }

    fun produceAndDeliver(passphrase: String) {
        if (exportMode == ExportMode.SAVE) {
            exportPass = passphrase
            app.backupSaveWatch.armed()
            saveLauncher.launch(resources.getString(R.string.backup_save_name))
            return
        }
        busy = true
        scope.launch {
            val file = File(File(ctx.cacheDir, "backups").apply { mkdirs() }, resources.getString(R.string.backup_save_name))
            val result = runCatching {
                val fd = withContext(Dispatchers.IO) {
                    ParcelFileDescriptor.open(
                        file,
                        ParcelFileDescriptor.MODE_WRITE_ONLY or ParcelFileDescriptor.MODE_CREATE or
                            ParcelFileDescriptor.MODE_TRUNCATE,
                    ).detachFd()
                }
                writeBackup(fd, passphrase)
            }
            busy = false
            result.onSuccess { shareViaProvider(file) }
                .onFailure {
                    file.delete()
                    note = BackupNote(resources.getString(newerAppNotice(it, R.string.backup_export_fail)), failed = true)
                }
        }
    }

    // ── Import: the restore flow (TASK-561/562 share it) ──
    val restore = rememberRestoreFlow(onNote = { note = it })
    val working = busy || restore.busy

    // TASK-190: leaving mid-operation is blocked, not just ignored by the rows.
    BackHandler(enabled = working) {}

    Column(
        modifier = Modifier
            .fillMaxSize()
            .background(MaterialTheme.colorScheme.background),
    ) {
        ScreenHeader(title = stringResource(R.string.backup_title), onBack = { if (!working) onBack() })
        if (working) LinearProgressIndicator(modifier = Modifier.fillMaxWidth())
        Column(modifier = Modifier.verticalScroll(rememberScrollState())) {
            // TASK-720: all a move to a new phone needs, on one screen of the
            // second level — the phrase and the password first, then the file.
            RecoveryGroup(enabled = !working, onOpenPhrase = onOpenPhrase, onOpenPassword = onOpenPassword)
            BackupRows(
                withFiles = withFiles,
                filesLine = filesBytes?.let {
                    stringResource(R.string.backup_with_files_sub, Formatter.formatShortFileSize(ctx, it))
                } ?: stringResource(R.string.backup_with_files_sub_unknown),
                working = working,
                onWithFiles = { withFiles = it },
                onExport = { mode ->
                    exportMode = mode
                    exportStage = ExportStage.ACK
                },
                onRestore = restore::start,
            )
            note?.let { BackupNoteText(it) }
            BackupNoteCard()
        }
    }

    /** TASK-569: [password] becomes the account password, then locks the copy. */
    fun saveAndExport(password: String) {
        busy = true
        scope.launch {
            val step = saveAccountPassword(
                session,
                password,
                proven,
                load = { IdentityDek.load(ctx) },
                // Argon2id: off the main dispatcher where the policy test can see it.
                wrap = { dek, pw -> withContext(Dispatchers.IO) { app.nodeRepository.recoveryWrapDek(dek, pw) } },
            )
            proven = ""
            busy = false
            when (step) {
                RecoveryStep.Done -> produceAndDeliver(password)
                RecoveryStep.WrongSecret ->
                    note = BackupNote(resources.getString(R.string.recovery_save_failed), failed = true)
                is RecoveryStep.Failed -> note = BackupNote(resources.getString(step.notice), failed = true)
            }
        }
    }

    // ── Export dialogs ──
    when (exportStage) {
        ExportStage.ACK -> AcknowledgeDialog(
            onContinue = {
                // TASK-211: the export gate asks for whatever secret exists —
                // the account password, else the app-lock PIN.
                exportStage =
                    if (session.proof() == RecoverySession.Proof.NONE) ExportStage.PASS
                    else ExportStage.RECOVERY
            },
            onDismiss = { exportStage = ExportStage.IDLE },
        )
        ExportStage.RECOVERY -> RecoveryVerifyDialog(
            pin = session.proof() == RecoverySession.Proof.PIN,
            onVerified = { secret ->
                // TASK-569: the account password locks the copy; a PIN, or an
                // account password set under the older, shorter rule, asks for
                // a new one first.
                val passphrase = exportPassphrase(session.proof(), secret)
                if (passphrase != null) {
                    exportStage = ExportStage.IDLE
                    produceAndDeliver(passphrase)
                } else {
                    proven = secret
                    exportStage = ExportStage.PASS
                }
            },
            onDismiss = { exportStage = ExportStage.IDLE },
            verify = session::authenticate,
        )
        ExportStage.PASS -> BackupPassDialog(
            intro = if (session.proof() == RecoverySession.Proof.RECOVERY_PASSWORD) {
                R.string.backup_pw_stronger
            } else {
                R.string.backup_pw_intro
            },
            onConfirm = {
                exportStage = ExportStage.IDLE
                saveAndExport(it)
            },
            onDismiss = { exportStage = ExportStage.IDLE; proven = "" },
        )
        ExportStage.IDLE -> Unit
    }
}

/**
 * TASK-569: the passphrase the copy is locked with, given the secret the
 * export was confirmed with — the account password itself, when it meets the
 * backup's rule. `null`: a new account password is set first (a PIN was
 * shown, or the account password predates the rule).
 */
internal fun exportPassphrase(proof: RecoverySession.Proof, secret: String): String? =
    secret.takeIf { proof == RecoverySession.Proof.RECOVERY_PASSWORD && BackupPasswordPolicy.isValid(it) }

private enum class ExportStage { IDLE, ACK, RECOVERY, PASS }

/**
 * Runs a restore that must finish once it has started (TASK-190). [teardown]
 * takes the node down and returns once it has stopped (TASK-306: a late write
 * of the old node would land in staging and be lost), so a screen scope
 * cancelled mid-way (Back, leaving the
 * screen) must not strand it: the sequence runs non-cancellable and [finish]
 * always brings the node back. If the scope is cancelled before the job
 * starts, none of it runs.
 */
internal fun CoroutineScope.launchRestore(
    teardown: suspend () -> Unit,
    apply: suspend () -> Boolean,
    finish: (Boolean) -> Unit,
): Job = launch {
    withContext(NonCancellable) {
        teardown()
        finish(apply())
    }
}

/**
 * TASK-190: removes a document the save picker created but no backup was
 * written to. Best effort: a provider that refuses leaves it, and the
 * failure note already tells the user the save did not happen.
 */
internal fun discardDocument(resolver: ContentResolver, uri: Uri) {
    runCatching { DocumentsContract.deleteDocument(resolver, uri) }
        .onFailure { Timber.w(it, "could not remove the unwritten backup file") }
}

/** SAVE = SAF CreateDocument (to disk); SHARE = FileProvider + ACTION_SEND. */
private enum class ExportMode { SAVE, SHARE }

/**
 * The recovery rows, each with its state: whether the phrase was checked
 * (TASK-561), whether an account password is set; both re-read on resume —
 * they change on the screens these rows open. TASK-720: they moved here from
 * Account, so the phrase, the password and the file are one screen.
 */
@Composable
private fun RecoveryGroup(enabled: Boolean, onOpenPhrase: () -> Unit, onOpenPassword: () -> Unit) {
    val ctx = LocalContext.current
    val app = remember { MinApp.from(ctx) }
    val flag = remember { PhraseCheckFlag(app.prefs) }
    var pending by remember { mutableStateOf(flag.pending) }
    var passwordSet by remember { mutableStateOf(app.recoverySession.isSet()) }
    LifecycleResumeEffect(Unit) {
        pending = flag.pending
        passwordSet = app.recoverySession.isSet()
        onPauseOrDispose {}
    }
    SettingsGroup(label = stringResource(R.string.account_recovery)) {
        SettingsRow(
            title = stringResource(R.string.id_backup_phrase),
            modifier = Modifier.settingTag(Setting.PHRASE_ENTRY),
            subtitle = stringResource(if (pending) R.string.account_phrase_unchecked else R.string.account_phrase_checked),
            subtitleColor = if (pending) MaterialTheme.minColors.warn else MaterialTheme.minColors.okInk,
            icon = MinIcons.Words,
            trailing = Trailing.Chevron,
            enabled = enabled,
            onClick = onOpenPhrase,
        )
        SettingsRow(
            title = stringResource(R.string.s_recovery),
            modifier = Modifier.settingTag(Setting.PASSWORD_ENTRY),
            subtitle = stringResource(if (passwordSet) R.string.account_password_set else R.string.account_password_unset),
            icon = MinIcons.Key,
            trailing = Trailing.Chevron,
            enabled = enabled,
            onClick = onOpenPassword,
        )
    }
}

/**
 * TASK-674 (1.2): the backup's rows — whether the files go into it, the two
 * ways to make one, the way back. Nothing is tappable while one is running.
 */
@Composable
private fun BackupRows(
    withFiles: Boolean,
    filesLine: String,
    working: Boolean,
    onWithFiles: (Boolean) -> Unit,
    onExport: (ExportMode) -> Unit,
    onRestore: () -> Unit,
) {
    SettingsGroup(label = stringResource(R.string.s_backup)) {
        SettingsRow(
            title = stringResource(R.string.backup_with_files),
            modifier = Modifier.settingTag(Setting.BACKUP_WITH_FILES),
            subtitle = filesLine,
            icon = MinIcons.Paperclip,
            trailing = Trailing.Switch(withFiles),
            enabled = !working,
            onToggle = onWithFiles,
        )
    }
    SettingsGroup(label = stringResource(R.string.backup_make)) {
        SettingsRow(
            title = stringResource(R.string.backup_export),
            modifier = Modifier.settingTag(Setting.BACKUP_SAVE),
            subtitle = stringResource(R.string.backup_export_sub),
            icon = MinIcons.FileSave,
            trailing = Trailing.Chevron,
            enabled = !working,
            onClick = { onExport(ExportMode.SAVE) },
        )
        SettingsRow(
            title = stringResource(R.string.backup_share),
            modifier = Modifier.settingTag(Setting.BACKUP_SHARE),
            subtitle = stringResource(R.string.backup_share_sub),
            icon = MinIcons.Share,
            trailing = Trailing.Chevron,
            enabled = !working,
            onClick = { onExport(ExportMode.SHARE) },
        )
    }
    SettingsGroup(label = stringResource(R.string.backup_restore_label)) {
        SettingsRow(
            title = stringResource(R.string.backup_import),
            modifier = Modifier.settingTag(Setting.BACKUP_RESTORE),
            subtitle = stringResource(R.string.backup_import_sub),
            icon = MinIcons.Restore,
            trailing = Trailing.Chevron,
            enabled = !working,
            onClick = onRestore,
        )
    }
}

/** What a new phone needs: the file, the phrase and the password (TASK-569: true in every state). */
@Composable
private fun BackupNoteCard() {
    Row(
        modifier = Modifier
            .settingTag(Setting.BACKUP_NOTE)
            .padding(start = MinSpacing.s12, end = MinSpacing.s12, top = MinSpacing.s16)
            .fillMaxWidth()
            .clip(MinShapes.card)
            .background(MaterialTheme.minColors.surface2)
            .padding(MinSpacing.s16),
        horizontalArrangement = Arrangement.spacedBy(MinSpacing.s12),
    ) {
        Icon(MinIcons.Info, null, tint = MaterialTheme.minColors.text2, modifier = Modifier.size(18.dp))
        Text(
            stringResource(R.string.backup_footer),
            color = MaterialTheme.minColors.text2,
            style = MaterialTheme.typography.bodySmall,
        )
    }
}

@Composable
private fun AcknowledgeDialog(onContinue: () -> Unit, onDismiss: () -> Unit) {
    var ack by remember { mutableStateOf(false) }
    MinDialog(
        onDismissRequest = onDismiss,
        title = { Text(stringResource(R.string.backup_warn_title)) },
        text = {
            Column {
                Text(stringResource(R.string.backup_warn_body))
                // The AND gate costs the unrecoverability of the password — say so
                // BEFORE creating the copy, not after the loss (decision
                // 2026-08-12, the price is named explicitly).
                Text(
                    stringResource(R.string.backup_warn_lost),
                    color = MaterialTheme.minColors.warn,
                    style = MaterialTheme.typography.bodySmall,
                    modifier = Modifier.padding(top = MinSpacing.s12),
                )
                // TASK-719 (design audit №53): the words tick the box too — one
                // toggle for the whole row, as the member list's.
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    modifier = Modifier
                        .fillMaxWidth()
                        .toggleable(value = ack, role = Role.Checkbox, onValueChange = { ack = it }),
                ) {
                    Checkbox(checked = ack, onCheckedChange = null)
                    Text(stringResource(R.string.backup_warn_ack))
                }
            }
        },
        confirmButton = {
            DialogPrimaryButton(enabled = ack, onClick = onContinue) {
                Text(stringResource(R.string.backup_continue))
            }
        },
        dismissButton = {
            DialogGhostButton(onClick = onDismiss) { Text(stringResource(R.string.cancel)) }
        },
    )
}

@Composable
private fun RecoveryVerifyDialog(
    pin: Boolean,
    onVerified: (String) -> Unit,
    onDismiss: () -> Unit,
    verify: suspend (String) -> Boolean,
) {
    var pw by remember { mutableStateOf("") }
    var error by remember { mutableStateOf(false) }
    var busy by remember { mutableStateOf(false) }
    val scope = rememberCoroutineScope()
    // TASK-719 (design audit №12): while the check runs the dialog does not
    // close, says it is checking and takes no Cancel.
    MinDialog(
        onDismissRequest = onDismiss,
        secure = true, // TASK-194
        dismissible = !busy,
        title = {
            Text(stringResource(if (pin) R.string.backup_pin_title else R.string.backup_recovery_title))
        },
        text = {
            Column {
                Text(stringResource(if (pin) R.string.backup_pin_hint else R.string.backup_recovery_hint))
                PassField(
                    pw,
                    { pw = it; error = false },
                    stringResource(if (pin) R.string.applock_enter_pin else R.string.recovery_pw_label),
                    digits = pin,
                )
                if (error) FieldError(stringResource(if (pin) R.string.applock_wrong_pin else R.string.recovery_wrong))
            }
        },
        confirmButton = {
            DialogPrimaryButton(enabled = pw.isNotEmpty() && !busy, onClick = {
                busy = true
                scope.launch {
                    val ok = verify(pw)
                    busy = false
                    if (ok) onVerified(pw) else error = true
                }
            }) {
                // №39: it confirms an export, it unlocks nothing.
                Text(stringResource(if (busy) R.string.backup_checking else R.string.action_confirm))
            }
        },
        dismissButton = {
            DialogGhostButton(enabled = !busy, onClick = onDismiss) { Text(stringResource(R.string.cancel)) }
        },
    )
}

@Composable
private fun BackupPassDialog(@StringRes intro: Int, onConfirm: (String) -> Unit, onDismiss: () -> Unit) {
    var pw by remember { mutableStateOf("") }
    var confirm by remember { mutableStateOf("") }
    // TASK-558: a rule the password breaks is said after the press, not
    // from its first letter, and the button stays live.
    var tried by remember { mutableStateOf(false) }
    val policyOk = BackupPasswordPolicy.isValid(pw)
    val match = pw == confirm
    MinDialog(
        onDismissRequest = onDismiss,
        secure = true, // TASK-194
        discardGuard = pw.isNotEmpty() || confirm.isNotEmpty(),
        title = { Text(stringResource(R.string.backup_pw_title)) },
        text = {
            Column {
                Text(stringResource(intro), style = MaterialTheme.typography.bodyMedium)
                // Measurement: the class count lets "Password123!" through (≈10 minutes of
                // brute force on a farm), while a long phrase of words does not let it through
                // without a digit. The hint leads there, where the strength is real.
                Text(
                    stringResource(R.string.backup_pw_hint),
                    color = MaterialTheme.minColors.text3,
                    style = MaterialTheme.typography.bodySmall,
                )
                PassField(pw, { pw = it }, stringResource(R.string.recovery_pw_label))
                PassField(confirm, { confirm = it }, stringResource(R.string.recovery_pw_confirm))
                val err = when {
                    !tried -> " "
                    !policyOk -> stringResource(R.string.backup_pw_policy)
                    !match -> stringResource(R.string.recovery_pw_mismatch)
                    else -> " "
                }
                FieldError(err)
            }
        },
        confirmButton = {
            DialogPrimaryButton(onClick = {
                tried = true
                if (policyOk && match) onConfirm(pw)
            }) {
                Text(stringResource(R.string.applock_save))
            }
        },
        dismissButton = {
            DialogGhostButton(onClick = onDismiss) { Text(stringResource(R.string.cancel)) }
        },
    )
}

/**
 * TASK-553: the password and the 24 words of a restore, tried in place. The
 * dialog stays open until the backup opens: a wrong secret is said under the
 * fields and leaves both as typed, and the file is not picked again. The
 * input lives in memory only — it is the key to the backup.
 */
@Composable
internal fun <T> RestoreSecretHost(
    parse: suspend (pass: String, words: String) -> T,
    onParsed: (T) -> Unit,
    onCancel: () -> Unit,
) {
    val resources = LocalContext.current.resources
    val scope = rememberCoroutineScope()
    var error by remember { mutableStateOf<String?>(null) }
    var checking by remember { mutableStateOf(false) }
    SecretDialog(
        error = error,
        checking = checking,
        onSubmit = { pass, words ->
            phraseLengthRefusal(words)?.let {
                error = resources.getString(it)
                return@SecretDialog
            }
            error = null
            checking = true
            scope.launch {
                val res = runCatching { parse(pass, words) }
                checking = false
                res.onSuccess(onParsed).onFailure {
                    Timber.w(it, "backup secret refused")
                    error = resources.getString(newerAppNotice(it, R.string.backup_bad))
                }
            }
        },
        onDismiss = { if (!checking) onCancel() },
    )
}

/**
 * The account password and the 24 words that open a chosen backup file.
 * TASK-719 (design audit №3): with either typed, a swipe, a tap outside or
 * Back asks before throwing them away; the file would be chosen anew.
 */
@Composable
internal fun SecretDialog(
    error: String?,
    checking: Boolean,
    onSubmit: (String, String) -> Unit,
    onDismiss: () -> Unit,
) {
    var pass by remember { mutableStateOf("") }
    var words by remember { mutableStateOf("") }
    MinDialog(
        onDismissRequest = onDismiss,
        secure = true, // TASK-194
        discardGuard = pass.isNotEmpty() || words.isNotEmpty(),
        title = { Text(stringResource(R.string.backup_secret_title)) },
        text = {
            Column {
                Text(
                    stringResource(R.string.backup_secret_hint),
                    color = MaterialTheme.minColors.text3,
                    style = MaterialTheme.typography.bodySmall,
                )
                PassField(pass, { pass = it }, stringResource(R.string.recovery_pw_label))
                OutlinedTextField(
                    value = words,
                    onValueChange = { words = it.takeWithoutSplitting(256) },
                    label = { Text(stringResource(R.string.backup_mnem_label)) },
                    singleLine = false,
                    maxLines = 6,
                    // `KEY-MATERIAL-TO-IME-NO-PASSWORD-KEYBOARD`: a BIP39 phrase is
                    // the master secret of the identity, and the field had neither masking nor
                    // keyboardOptions at all: the words went to the keyboard dictionary.
                    // We deliberately do not set masking — 24 words cannot be entered blind —
                    // but we disable IME learning.
                    keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Password),
                    modifier = Modifier.fillMaxWidth(),
                )
                error?.let {
                    Text(
                        it,
                        color = MaterialTheme.colorScheme.error,
                        style = MaterialTheme.typography.bodySmall,
                        modifier = Modifier
                            .padding(top = MinSpacing.s8)
                            .semantics { liveRegion = LiveRegionMode.Polite },
                    )
                }
            }
        },
        confirmButton = {
            DialogPrimaryButton(
                enabled = pass.isNotBlank() && words.isNotBlank() && !checking,
                onClick = { onSubmit(pass, words.trim()) },
            ) { Text(stringResource(if (checking) R.string.backup_checking else R.string.backup_open)) }
        },
        dismissButton = {
            DialogGhostButton(onClick = onDismiss, enabled = !checking) {
                Text(stringResource(R.string.cancel))
            }
        },
    )
}

@Composable
internal fun RestoreConfirmDialog(
    name: String,
    fingerprint: String,
    existing: Boolean,
    onProceed: () -> Unit,
    onDismiss: () -> Unit,
) {
    MinDialog(
        onDismissRequest = onDismiss,
        title = { Text(stringResource(R.string.backup_confirm_title)) },
        text = {
            Column {
                Text(stringResource(R.string.backup_confirm_body, name, fingerprint))
                if (existing) {
                    Text(
                        stringResource(R.string.backup_exists_body),
                        color = MaterialTheme.minColors.warn,
                        style = MaterialTheme.typography.bodySmall,
                        modifier = Modifier.padding(top = MinSpacing.s12),
                    )
                }
            }
        },
        confirmButton = {
            // Overwriting an existing account is destructive: stop colour, as the prototype.
            DialogPrimaryButton(stop = existing, onClick = onProceed) {
                Text(
                    stringResource(
                        if (existing) R.string.backup_wipe else R.string.backup_confirm_ok,
                    ),
                )
            }
        },
        dismissButton = {
            DialogGhostButton(onClick = onDismiss) { Text(stringResource(R.string.cancel)) }
        },
    )
}

@Composable
internal fun WipeConfirmDialog(onConfirm: () -> Unit, onDismiss: () -> Unit) {
    val token = stringResource(R.string.backup_wipe_token)
    var typed by remember { mutableStateOf("") }
    MinDialog(
        onDismissRequest = onDismiss,
        title = { Text(stringResource(R.string.backup_wipe_title)) },
        text = {
            Column {
                Text(stringResource(R.string.backup_wipe_body))
                OutlinedTextField(
                    value = typed,
                    onValueChange = { typed = it },
                    label = { Text(stringResource(R.string.backup_wipe_token_hint, token)) },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth(),
                )
            }
        },
        confirmButton = {
            // TASK-719 (design audit №14): «стереть» typed in lower case counts too.
            DialogPrimaryButton(stop = true, enabled = typed.trim().equals(token, ignoreCase = true), onClick = onConfirm) {
                Text(
                    stringResource(R.string.backup_wipe_confirm),
                )
            }
        },
        dismissButton = {
            DialogGhostButton(onClick = onDismiss) { Text(stringResource(R.string.cancel)) }
        },
    )
}

/**
 * A password field of the backup dialogs; [digits] — the app-lock PIN,
 * on the digit keyboard (TASK-719, design audit №15). Both the backup
 * password and the recovery password pass through it; [SecretField] keeps
 * the keyboard's learning off.
 */
@Composable
private fun PassField(value: String, onChange: (String) -> Unit, label: String, digits: Boolean = false) {
    SecretField(value, { onChange(it.takeWithoutSplitting(128)) }, label, digits = digits)
}

/** Outcome of the last backup action, shown under the rows. */
internal data class BackupNote(val text: String, val failed: Boolean)

/**
 * TASK-190: a saved or restored backup was painted in the warning tone, and
 * TalkBack said nothing when a result appeared. Failures use the error colour,
 * success the readable green, and the text is announced when it appears.
 */
@Composable
internal fun BackupNoteText(note: BackupNote) {
    Text(
        note.text,
        color = if (note.failed) MaterialTheme.colorScheme.error else MaterialTheme.minColors.okInk,
        style = MaterialTheme.typography.bodyMedium,
        modifier = Modifier
            .padding(MinSpacing.s16)
            .semantics { liveRegion = LiveRegionMode.Polite },
    )
}

/** Words in a recovery phrase; mirrors `min_identity::mnemonic::PHRASE_WORDS`. */
internal const val RECOVERY_PHRASE_WORDS = 24

/**
 * TASK-390: the message for a phrase that is not 24 words, or null when the
 * count is right. Checked before the backup is opened, so a 12-word phrase
 * is not reported as a wrong password.
 */
@androidx.annotation.StringRes
internal fun phraseLengthRefusal(words: String): Int? {
    val count = words.split(Regex("\\s+")).count { it.isNotEmpty() }
    return if (count == RECOVERY_PHRASE_WORDS) null else R.string.backup_phrase_24_only
}
