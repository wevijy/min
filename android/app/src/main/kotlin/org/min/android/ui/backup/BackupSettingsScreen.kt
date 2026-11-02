// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.backup

import android.content.ContentResolver
import android.content.Intent
import android.net.Uri
import android.os.ParcelFileDescriptor
import android.provider.DocumentsContract
import android.text.format.Formatter
import androidx.activity.compose.BackHandler
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.background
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
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.unit.dp
import androidx.core.content.FileProvider
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.min.android.recovery.BackupPasswordPolicy
import org.min.android.recovery.BackupRestore
import org.min.android.security.IdentityDek
import org.min.android.MainActivity
import org.min.android.MinApp
import org.min.android.R
import org.min.android.recovery.RecoverySession
import org.min.android.security.AppLockVault
import org.min.android.ui.components.DialogGhostButton
import org.min.android.ui.components.DialogPrimaryButton
import org.min.android.ui.components.MinDialog
import org.min.android.ui.components.MinRow
import org.min.android.ui.settings.ToggleRow
import org.min.android.ui.components.ScreenHeader
import org.min.android.ui.theme.minColors
import uniffi.min_ffi.BackupContent
import java.io.File
import timber.log.Timber
import org.min.android.ui.takeWithoutSplitting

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
fun BackupSettingsScreen(onBack: () -> Unit) {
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
            app.nodeRepository.backupExportFd(
                app.filesDir.absolutePath,
                app.activeIdentity ?: error("no active identity"),
                dek,
                passphrase,
                fd,
                withFiles,
            )
        } finally {
            dek.fill(0)
        }
    }

    val saveLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.CreateDocument("application/octet-stream"),
    ) { uri: Uri? ->
        val passphrase = exportPass
        exportPass = null
        if (uri == null) return@rememberLauncherForActivityResult
        if (passphrase == null) {
            // TASK-190: the screen was recreated while the picker was open and
            // the passphrase it held is gone; say so, and remove the empty
            // file the picker has already created.
            discardDocument(ctx.contentResolver, uri)
            note = BackupNote(resources.getString(R.string.backup_export_fail), failed = true)
            return@rememberLauncherForActivityResult
        }
        busy = true
        scope.launch {
            val written = runCatching {
                val fd = withContext(Dispatchers.IO) {
                    ctx.contentResolver.openFileDescriptor(uri, "wt")?.detachFd()
                } ?: error("no output descriptor")
                writeBackup(fd, passphrase)
            }
            busy = false
            written.onSuccess { note = BackupNote(resources.getString(R.string.backup_exported), failed = false) }
                .onFailure {
                    Timber.w(it, "backup export write failed")
                    // TASK-190: a half-written backup file is worse than none.
                    discardDocument(ctx.contentResolver, uri)
                    note = BackupNote(resources.getString(R.string.backup_export_fail), failed = true)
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
                    note = BackupNote(resources.getString(R.string.backup_export_fail), failed = true)
                }
        }
    }

    // ── Import pipeline state ──
    var importSecret by remember { mutableStateOf(false) }
    var importBlob by remember { mutableStateOf<ByteArray?>(null) }
    // TASK-338: the restore reads the files from the same document again.
    var importUri by remember { mutableStateOf<Uri?>(null) }
    var parsed by remember { mutableStateOf<BackupContent?>(null) }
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
                    note = BackupNote(resources.getString(R.string.backup_too_big), failed = true)
                } else {
                    importBlob = blob
                    importUri = uri
                    importSecret = true
                }
            }.onFailure {
                Timber.w(it, "backup head read failed")
                note = BackupNote(resources.getString(R.string.backup_bad), failed = true)
            }
        }
    }

    fun runRestore(content: BackupContent) {
        // TASK-190: one restore at a time. The confirm dialog closes at once;
        // a second Proceed would apply `content` after the first run zeroed it.
        if (busy) return
        busy = true
        parsed = null
        val source = importUri
        var missing = 0uL
        scope.launchRestore(
            // A: teardown of the node on main (the owner of the bind lifecycle = Activity;
            // unbind/stopService — like onRecoveryLogout, NOT from the IO thread).
            teardown = { (ctx as? MainActivity)?.onRestoreTeardown() },
            apply = { withContext(Dispatchers.IO) {
                // B′+B: clear the pointers (atomic) and MOVE the identity files into
                // staging, rather than delete — `RESTORE-WIPES-BEFORE-APPLY-NO-ROLLBACK`.
                val point = BackupRestore.stageForRestore(app.filesDir, store)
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
                        // E: point to the restored account (atomic).
                        BackupRestore.finalizeRestore(store, content.name)
                    }.onSuccess {
                        BackupRestore.discardRestorePoint(point)
                    }.onFailure {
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
            busy = false
            if (ok) {
                // F: fresh Service+NodeApi (getOrCreate will load the backup DEK).
                app.resetNode()
                (ctx as? MainActivity)?.onOnboardingComplete()
                note = BackupNote(
                    if (missing == 0uL) {
                        resources.getString(R.string.backup_restored)
                    } else {
                        resources.getString(R.string.backup_restored_missing, missing.toInt())
                    },
                    failed = false,
                )
            } else {
                // The rollback returned the former account and pointers, but the node was already
                // stopped by step A — start it again, otherwise the "failure" looks like
                // a loss of an account that no longer exists.
                app.resetNode()
                (ctx as? MainActivity)?.onOnboardingComplete()
                note = BackupNote(resources.getString(R.string.backup_restore_fail), failed = true)
            }
        }
    }

    // TASK-190: leaving mid-operation is blocked, not just ignored by the rows.
    BackHandler(enabled = busy) {}

    Column(
        modifier = Modifier
            .fillMaxSize()
            .background(MaterialTheme.colorScheme.background),
    ) {
        ScreenHeader(title = stringResource(R.string.backup_title), onBack = { if (!busy) onBack() })
        if (busy) LinearProgressIndicator(modifier = Modifier.fillMaxWidth())
        Column(
            modifier = Modifier
                .verticalScroll(rememberScrollState())
                .background(MaterialTheme.colorScheme.surface),
        ) {
            // The backup phrase — moved from IdentityScreen (the account). This is a
            // recovery secret, a place next to the export/import of the backup.
            BackupPhraseCard()
            ToggleRow(
                title = stringResource(R.string.backup_with_files),
                subtitle = filesBytes?.let {
                    stringResource(R.string.backup_with_files_sub, Formatter.formatShortFileSize(ctx, it))
                } ?: stringResource(R.string.backup_with_files_sub_unknown),
                on = withFiles,
                onChange = { withFiles = it },
            )
            MinRow(
                title = stringResource(R.string.backup_export),
                subtitle = stringResource(R.string.backup_export_sub),
                onClick = if (busy) null else {
                    {
                        exportMode = ExportMode.SAVE
                        exportStage = ExportStage.ACK
                    }
                },
            )
            MinRow(
                title = stringResource(R.string.backup_share),
                subtitle = stringResource(R.string.backup_share_sub),
                onClick = if (busy) null else {
                    {
                        exportMode = ExportMode.SHARE
                        exportStage = ExportStage.ACK
                    }
                },
            )
            MinRow(
                title = stringResource(R.string.backup_import),
                subtitle = stringResource(R.string.backup_import_sub),
                onClick = if (busy) null else { { openLauncher.launch(arrayOf("*/*")) } },
            )
        }
        note?.let { BackupNoteText(it) }
        Text(
            stringResource(R.string.backup_footer),
            color = MaterialTheme.minColors.text3,
            style = MaterialTheme.typography.bodySmall,
            modifier = Modifier.padding(16.dp),
        )
    }

    // ── Export dialogs ──
    when (exportStage) {
        ExportStage.ACK -> AcknowledgeDialog(
            onContinue = {
                // TASK-211: the export gate asks for whatever secret exists —
                // the recovery password, else the app-lock PIN.
                exportStage =
                    if (session.proof() == RecoverySession.Proof.NONE) ExportStage.PASS
                    else ExportStage.RECOVERY
            },
            onDismiss = { exportStage = ExportStage.IDLE },
        )
        ExportStage.RECOVERY -> RecoveryVerifyDialog(
            pin = session.proof() == RecoverySession.Proof.PIN,
            onVerified = { exportStage = ExportStage.PASS },
            onDismiss = { exportStage = ExportStage.IDLE },
            verify = session::authenticate,
        )
        ExportStage.PASS -> BackupPassDialog(
            onConfirm = {
                exportStage = ExportStage.IDLE
                produceAndDeliver(it)
            },
            onDismiss = { exportStage = ExportStage.IDLE },
        )
        ExportStage.IDLE -> Unit
    }

    // ── Import dialogs ──
    importBlob?.takeIf { importSecret }?.let { blob ->
        RestoreSecretHost(
            parse = { pass, words ->
                withContext(Dispatchers.IO) { app.nodeRepository.backupImportParse(blob, pass, words) }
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
        ConfirmDialog(
            name = content.name,
            fingerprint = BackupRestore.fingerprint(content.identity.destinationHashHex),
            existing = exists,
            onProceed = { if (exists) showWipe = true else runRestore(content) },
            onDismiss = { parsed = null },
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
}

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
private fun discardDocument(resolver: ContentResolver, uri: Uri) {
    runCatching { DocumentsContract.deleteDocument(resolver, uri) }
        .onFailure { Timber.w(it, "could not remove the unwritten backup file") }
}

/** SAVE = SAF CreateDocument (to disk); SHARE = FileProvider + ACTION_SEND. */
private enum class ExportMode { SAVE, SHARE }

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
                    modifier = Modifier.padding(top = 12.dp),
                )
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Checkbox(checked = ack, onCheckedChange = { ack = it })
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
            DialogGhostButton(onClick = onDismiss) { Text(stringResource(android.R.string.cancel)) }
        },
    )
}

@Composable
private fun RecoveryVerifyDialog(
    pin: Boolean,
    onVerified: () -> Unit,
    onDismiss: () -> Unit,
    verify: suspend (String) -> Boolean,
) {
    var pw by remember { mutableStateOf("") }
    var error by remember { mutableStateOf(false) }
    var busy by remember { mutableStateOf(false) }
    val scope = rememberCoroutineScope()
    MinDialog(
        onDismissRequest = onDismiss,
        secure = true, // TASK-194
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
                )
                if (error) {
                    Text(
                        stringResource(if (pin) R.string.applock_wrong_pin else R.string.recovery_wrong),
                        color = MaterialTheme.minColors.warn,
                        style = MaterialTheme.typography.bodySmall,
                    )
                }
            }
        },
        confirmButton = {
            DialogPrimaryButton(enabled = pw.isNotEmpty() && !busy, onClick = {
                busy = true
                scope.launch {
                    val ok = verify(pw)
                    busy = false
                    if (ok) onVerified() else error = true
                }
            }) { Text(stringResource(R.string.applock_unlock)) }
        },
        dismissButton = {
            DialogGhostButton(onClick = onDismiss) { Text(stringResource(android.R.string.cancel)) }
        },
    )
}

@Composable
private fun BackupPassDialog(onConfirm: (String) -> Unit, onDismiss: () -> Unit) {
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
                Text(
                    err,
                    color = MaterialTheme.minColors.warn,
                    style = MaterialTheme.typography.bodySmall,
                )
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
            DialogGhostButton(onClick = onDismiss) { Text(stringResource(android.R.string.cancel)) }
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
                    error = resources.getString(R.string.backup_bad)
                }
            }
        },
        onDismiss = { if (!checking) onCancel() },
    )
}

@Composable
private fun SecretDialog(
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
                )
                error?.let {
                    Text(
                        it,
                        color = MaterialTheme.colorScheme.error,
                        style = MaterialTheme.typography.bodySmall,
                        modifier = Modifier
                            .padding(top = 8.dp)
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
                Text(stringResource(android.R.string.cancel))
            }
        },
    )
}

@Composable
private fun ConfirmDialog(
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
                        modifier = Modifier.padding(top = 12.dp),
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
            DialogGhostButton(onClick = onDismiss) { Text(stringResource(android.R.string.cancel)) }
        },
    )
}

@Composable
private fun WipeConfirmDialog(onConfirm: () -> Unit, onDismiss: () -> Unit) {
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
                )
            }
        },
        confirmButton = {
            DialogPrimaryButton(stop = true, enabled = typed.trim() == token, onClick = onConfirm) {
                Text(
                    stringResource(R.string.backup_wipe_confirm),
                )
            }
        },
        dismissButton = {
            DialogGhostButton(onClick = onDismiss) { Text(stringResource(android.R.string.cancel)) }
        },
    )
}

@Composable
private fun PassField(value: String, onChange: (String) -> Unit, label: String) {
    OutlinedTextField(
        value = value,
        onValueChange = { onChange(it.takeWithoutSplitting(128)) },
        label = { Text(label) },
        singleLine = true,
        visualTransformation = PasswordVisualTransformation(),
        // `KEY-MATERIAL-TO-IME-NO-PASSWORD-KEYBOARD`: masking is only
        // rendering; disabling IME learning asks for TYPE_TEXT_VARIATION_PASSWORD,
        // which is set by keyboardType. Both the backup password and
        // the recovery password pass through this field.
        keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Password),
    )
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
            .padding(16.dp)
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
