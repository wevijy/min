package org.min.android.ui.backup

import android.content.Intent
import android.net.Uri
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.selection.selectableGroup
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Checkbox
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.RadioButton
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.unit.dp
import androidx.core.content.FileProvider
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.min.android.BackupPasswordPolicy
import org.min.android.BackupRestore
import org.min.android.IdentityDek
import org.min.android.MainActivity
import org.min.android.MinApp
import org.min.android.R
import org.min.android.AppLockVault
import org.min.android.ui.components.MinRow
import org.min.android.ui.components.ScreenHeader
import org.min.android.ui.theme.minColors
import uniffi.min_ffi.BackupContent
import uniffi.min_ffi.BackupSecret
import uniffi.min_ffi.backupBlobIsAndGate
import uniffi.min_ffi.backupExport
import uniffi.min_ffi.backupImportApply
import uniffi.min_ffi.backupImportParse
import uniffi.min_ffi.recoveryUnwrapDek
import java.io.File

/** Жёсткий потолок на читаемый backup-файл (anti-DoS, advisor). */
private const val MAX_BACKUP_BYTES = 256L * 1024 * 1024

/**
 * IDEXPORT #3-S3 — экран backup. **Экспорт:** обязательный
 * acknowledge (в т.ч. «пароль невосстановим») + (если задан
 * recovery-пароль #1) проверка его перед выдачей файла →
 * backup-пароль по политике → SAF-файл. **Импорт:** SAF-файл → секрет
 * (AND-gate: пароль И слова; legacy V1: любой один) → M2 fingerprint-сверка →
 * Refuse если аккаунт уже есть (только явная «Стереть и восстановить»
 * с двойным подтверждением). Brick-критичная последовательность —
 * [BackupRestore] (advisor-чекпоинт).
 */
@Composable
fun BackupSettingsScreen(onBack: () -> Unit) {
    val ctx = LocalContext.current
    val app = remember { MinApp.from(ctx) }
    val session = remember { app.recoverySession }
    val store = remember { AppLockVault.sharedStore(app.prefs) }
    val scope = rememberCoroutineScope()

    var busy by remember { mutableStateOf(false) }
    var note by remember { mutableStateOf<String?>(null) }

    // ── Export pipeline state ──
    // exportMode фиксируется при тапе по строке («сохранить» ИЛИ «поделиться»);
    // диалоги ACK/RECOVERY/PASS не знают про режим — после PASS produce() сам
    // ветвит. Surgical: один pipeline, две terminal-ветки.
    var exportStage by remember { mutableStateOf(ExportStage.IDLE) }
    var exportMode by remember { mutableStateOf(ExportMode.SAVE) }
    var exportBytes by remember { mutableStateOf<ByteArray?>(null) }
    val saveLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.CreateDocument("application/octet-stream"),
    ) { uri: Uri? ->
        val bytes = exportBytes
        exportBytes = null
        if (uri == null || bytes == null) return@rememberLauncherForActivityResult
        runCatching {
            ctx.contentResolver.openOutputStream(uri)?.use { it.write(bytes) }
        }.onSuccess { note = ctx.getString(R.string.backup_exported) }
            .onFailure { note = ctx.getString(R.string.backup_export_fail) }
    }

    // MSGR-IDEXPORT share-file: best-effort cleanup на выходе с экрана.
    // cache/backups/ — privacy boundary: chooser-приложение уже получило
    // copy (необратимо), но локальная тень должна жить минимум.
    DisposableEffect(Unit) {
        onDispose {
            runCatching {
                File(ctx.cacheDir, "backups").listFiles()?.forEach { it.delete() }
            }
        }
    }

    fun shareViaProvider(bytes: ByteArray) {
        runCatching {
            val dir = File(ctx.cacheDir, "backups").apply { mkdirs() }
            val file = File(dir, ctx.getString(R.string.backup_save_name))
            file.writeBytes(bytes)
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
                Intent.createChooser(send, ctx.getString(R.string.backup_share_chooser))
                    .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK),
            )
        }.onFailure { note = ctx.getString(R.string.backup_share_fail) }
    }

    fun produceAndDeliver(passphrase: String) {
        busy = true
        scope.launch {
            val result = withContext(Dispatchers.IO) {
                runCatching {
                    val dek = IdentityDek.load(ctx)
                        ?: error("no device DEK")
                    backupExport(
                        app.filesDir.absolutePath,
                        app.activeIdentity ?: error("no active identity"),
                        dek,
                        passphrase,
                    )
                }
            }
            busy = false
            result.onSuccess { bytes ->
                when (exportMode) {
                    ExportMode.SAVE -> {
                        exportBytes = bytes
                        saveLauncher.launch(ctx.getString(R.string.backup_save_name))
                    }
                    ExportMode.SHARE -> shareViaProvider(bytes)
                }
            }.onFailure { note = ctx.getString(R.string.backup_export_fail) }
        }
    }

    // ── Import pipeline state ──
    var importSecret by remember { mutableStateOf(false) }
    var importBlob by remember { mutableStateOf<ByteArray?>(null) }
    // AND-gate (V2) спрашивает оба фактора сразу; legacy V1 — прежний
    // выбор «пароль ИЛИ слова». Версия читается из заголовка файла, а не
    // угадывается по неудачной попытке.
    var importAndGate by remember { mutableStateOf(true) }
    var parsed by remember { mutableStateOf<BackupContent?>(null) }
    var showWipe by remember { mutableStateOf(false) }
    val openLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.OpenDocument(),
    ) { uri: Uri? ->
        if (uri == null) return@rememberLauncherForActivityResult
        scope.launch {
            val bytes = withContext(Dispatchers.IO) {
                runCatching {
                    ctx.contentResolver.openInputStream(uri)?.use { readCapped(it) }
                }.getOrNull()
            }
            if (bytes == null) {
                note = ctx.getString(R.string.backup_too_big)
            } else {
                importAndGate = withContext(Dispatchers.IO) {
                    runCatching { backupBlobIsAndGate(bytes) }.getOrDefault(true)
                }
                importBlob = bytes
                importSecret = true
            }
        }
    }

    fun runRestore(content: BackupContent) {
        busy = true
        // A: teardown узла на main (владелец bind-lifecycle = Activity;
        // unbind/stopService — как onRecoveryLogout, НЕ из IO-потока).
        (ctx as? MainActivity)?.onRestoreTeardown()
        scope.launch {
            val ok = withContext(Dispatchers.IO) {
                runCatching {
                    // B′: очистить указатели/recovery (atomic).
                    BackupRestore.clearForRestore(store)
                    // B: стереть identity-файлы/store.
                    BackupRestore.wipeIdentityFiles(app.filesDir)
                    // C: backup-DEK под живой Keystore-мастер (handoff).
                    IdentityDek.store(ctx, content.dek)
                    // D: записать identity (db→seed→identity-ПОСЛЕДНИМ).
                    backupImportApply(app.filesDir.absolutePath, content, true)
                    // E: указать восстановленный аккаунт (atomic).
                    BackupRestore.finalizeRestore(store, content.name)
                }.isSuccess
            }
            busy = false
            parsed = null
            if (ok) {
                // F: свежий Service+NodeApi (getOrCreate загрузит backup-DEK).
                app.resetNode()
                (ctx as? MainActivity)?.onOnboardingComplete()
                note = ctx.getString(R.string.backup_restored)
            } else {
                note = ctx.getString(R.string.backup_restore_fail)
            }
        }
    }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .background(MaterialTheme.colorScheme.background),
    ) {
        ScreenHeader(title = stringResource(R.string.backup_title), onBack = onBack)
        Column(
            modifier = Modifier
                .verticalScroll(rememberScrollState())
                .background(MaterialTheme.colorScheme.surface),
        ) {
            // Backup-фраза — перенесена из IdentityScreen (аккаунт). Это
            // recovery-секрет, место рядом с экспортом/импортом бэкапа.
            BackupPhraseCard()
            MinRow(
                title = stringResource(R.string.backup_export),
                subtitle = stringResource(R.string.backup_export_sub),
                onClick = {
                    if (!busy) {
                        exportMode = ExportMode.SAVE
                        exportStage = ExportStage.ACK
                    }
                },
            )
            MinRow(
                title = stringResource(R.string.backup_share),
                subtitle = stringResource(R.string.backup_share_sub),
                onClick = {
                    if (!busy) {
                        exportMode = ExportMode.SHARE
                        exportStage = ExportStage.ACK
                    }
                },
            )
            MinRow(
                title = stringResource(R.string.backup_import),
                subtitle = stringResource(R.string.backup_import_sub),
                onClick = { if (!busy) openLauncher.launch(arrayOf("*/*")) },
            )
        }
        note?.let {
            Text(
                it,
                color = MaterialTheme.minColors.warn,
                style = MaterialTheme.typography.bodyMedium,
                modifier = Modifier.padding(16.dp),
            )
        }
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
                exportStage =
                    if (session.isSet()) ExportStage.RECOVERY else ExportStage.PASS
            },
            onDismiss = { exportStage = ExportStage.IDLE },
        )
        ExportStage.RECOVERY -> RecoveryVerifyDialog(
            onVerified = { exportStage = ExportStage.PASS },
            onDismiss = { exportStage = ExportStage.IDLE },
            verify = { pw ->
                val blobB64 = session.recoveryBlob() ?: return@RecoveryVerifyDialog false
                withContext(Dispatchers.IO) {
                    runCatching {
                        recoveryUnwrapDek(
                            android.util.Base64.decode(blobB64, android.util.Base64.NO_WRAP),
                            pw,
                        )
                    }.isSuccess
                }
            },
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
    if (importSecret) {
        SecretDialog(
            andGate = importAndGate,
            onSubmit = { secret ->
                importSecret = false
                val blob = importBlob ?: return@SecretDialog
                busy = true
                scope.launch {
                    val res = withContext(Dispatchers.IO) {
                        runCatching { backupImportParse(blob, secret) }
                    }
                    busy = false
                    res.onSuccess { parsed = it }
                        .onFailure { note = ctx.getString(R.string.backup_bad) }
                }
            },
            onDismiss = { importSecret = false; importBlob = null },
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

/** SAVE = SAF CreateDocument (на диск); SHARE = FileProvider + ACTION_SEND. */
private enum class ExportMode { SAVE, SHARE }

/** Читать поток с жёстким потолком [MAX_BACKUP_BYTES]; превышение → null. */
private fun readCapped(input: java.io.InputStream): ByteArray? {
    val buf = java.io.ByteArrayOutputStream()
    val chunk = ByteArray(64 * 1024)
    var total = 0L
    while (true) {
        val n = input.read(chunk)
        if (n < 0) break
        total += n
        if (total > MAX_BACKUP_BYTES) return null
        buf.write(chunk, 0, n)
    }
    return buf.toByteArray()
}

@Composable
private fun AcknowledgeDialog(onContinue: () -> Unit, onDismiss: () -> Unit) {
    var ack by remember { mutableStateOf(false) }
    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text(stringResource(R.string.backup_warn_title)) },
        text = {
            Column {
                Text(stringResource(R.string.backup_warn_body))
                // AND-gate стоит невосстановимости пароля — сказать это
                // ДО создания копии, а не после потери (решение автора
                // 2026-08-12, цена названа явно).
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
            TextButton(enabled = ack, onClick = onContinue) {
                Text(stringResource(R.string.backup_continue))
            }
        },
        dismissButton = {
            TextButton(onClick = onDismiss) { Text(stringResource(android.R.string.cancel)) }
        },
    )
}

@Composable
private fun RecoveryVerifyDialog(
    onVerified: () -> Unit,
    onDismiss: () -> Unit,
    verify: suspend (String) -> Boolean,
) {
    var pw by remember { mutableStateOf("") }
    var error by remember { mutableStateOf(false) }
    var busy by remember { mutableStateOf(false) }
    val scope = rememberCoroutineScope()
    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text(stringResource(R.string.backup_recovery_title)) },
        text = {
            Column {
                Text(stringResource(R.string.backup_recovery_hint))
                PassField(pw, { pw = it; error = false }, stringResource(R.string.recovery_pw_label))
                if (error) {
                    Text(
                        stringResource(R.string.recovery_wrong),
                        color = MaterialTheme.minColors.warn,
                        style = MaterialTheme.typography.bodySmall,
                    )
                }
            }
        },
        confirmButton = {
            TextButton(enabled = pw.isNotEmpty() && !busy, onClick = {
                busy = true
                scope.launch {
                    val ok = verify(pw)
                    busy = false
                    if (ok) onVerified() else error = true
                }
            }) { Text(stringResource(R.string.applock_unlock)) }
        },
        dismissButton = {
            TextButton(onClick = onDismiss) { Text(stringResource(android.R.string.cancel)) }
        },
    )
}

@Composable
private fun BackupPassDialog(onConfirm: (String) -> Unit, onDismiss: () -> Unit) {
    var pw by remember { mutableStateOf("") }
    var confirm by remember { mutableStateOf("") }
    val policyOk = BackupPasswordPolicy.isValid(pw)
    val match = pw == confirm
    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text(stringResource(R.string.backup_pw_title)) },
        text = {
            Column {
                PassField(pw, { pw = it }, stringResource(R.string.recovery_pw_label))
                PassField(confirm, { confirm = it }, stringResource(R.string.recovery_pw_confirm))
                val err = when {
                    pw.isEmpty() -> " "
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
            TextButton(enabled = policyOk && match, onClick = { onConfirm(pw) }) {
                Text(stringResource(R.string.applock_save))
            }
        },
        dismissButton = {
            TextButton(onClick = onDismiss) { Text(stringResource(android.R.string.cancel)) }
        },
    )
}

@Composable
private fun SecretDialog(
    andGate: Boolean,
    onSubmit: (BackupSecret) -> Unit,
    onDismiss: () -> Unit,
) {
    var useMnemonic by remember { mutableStateOf(false) }
    var value by remember { mutableStateOf("") }
    var pass by remember { mutableStateOf("") }
    var words by remember { mutableStateOf("") }
    val ready = if (andGate) pass.isNotBlank() && words.isNotBlank() else value.isNotBlank()
    AlertDialog(
        onDismissRequest = onDismiss,
        title = {
            Text(
                stringResource(
                    if (andGate) R.string.backup_secret_both_title else R.string.backup_secret_title,
                ),
            )
        },
        text = {
            if (andGate) {
                Column {
                    Text(
                        stringResource(R.string.backup_secret_both_hint),
                        color = MaterialTheme.minColors.text3,
                        style = MaterialTheme.typography.bodySmall,
                    )
                    PassField(pass, { pass = it }, stringResource(R.string.recovery_pw_label))
                    OutlinedTextField(
                        value = words,
                        onValueChange = { words = it.take(256) },
                        label = { Text(stringResource(R.string.backup_mnem_label)) },
                        singleLine = false,
                    )
                }
            } else {
                // Legacy V1 (OR-gate): файл открывает любой ОДИН фактор.
                Column(modifier = Modifier.selectableGroup()) {
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        RadioButton(selected = !useMnemonic, onClick = { useMnemonic = false; value = "" })
                        Text(stringResource(R.string.backup_secret_pass))
                    }
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        RadioButton(selected = useMnemonic, onClick = { useMnemonic = true; value = "" })
                        Text(stringResource(R.string.backup_secret_mnem))
                    }
                    if (useMnemonic) {
                        OutlinedTextField(
                            value = value,
                            onValueChange = { value = it.take(256) },
                            label = { Text(stringResource(R.string.backup_mnem_label)) },
                            singleLine = false,
                        )
                    } else {
                        PassField(value, { value = it }, stringResource(R.string.recovery_pw_label))
                    }
                }
            }
        },
        confirmButton = {
            TextButton(enabled = ready, onClick = {
                onSubmit(
                    when {
                        andGate -> BackupSecret.Both(pass, words.trim())
                        useMnemonic -> BackupSecret.Mnemonic(value.trim())
                        else -> BackupSecret.Passphrase(value)
                    },
                )
            }) { Text(stringResource(R.string.backup_open)) }
        },
        dismissButton = {
            TextButton(onClick = onDismiss) { Text(stringResource(android.R.string.cancel)) }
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
    AlertDialog(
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
            TextButton(onClick = onProceed) {
                Text(
                    stringResource(
                        if (existing) R.string.backup_wipe else R.string.backup_confirm_ok,
                    ),
                )
            }
        },
        dismissButton = {
            TextButton(onClick = onDismiss) { Text(stringResource(android.R.string.cancel)) }
        },
    )
}

@Composable
private fun WipeConfirmDialog(onConfirm: () -> Unit, onDismiss: () -> Unit) {
    val token = stringResource(R.string.backup_wipe_token)
    var typed by remember { mutableStateOf("") }
    AlertDialog(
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
            TextButton(enabled = typed.trim() == token, onClick = onConfirm) {
                Text(stringResource(R.string.backup_wipe_confirm))
            }
        },
        dismissButton = {
            TextButton(onClick = onDismiss) { Text(stringResource(android.R.string.cancel)) }
        },
    )
}

@Composable
private fun PassField(value: String, onChange: (String) -> Unit, label: String) {
    OutlinedTextField(
        value = value,
        onValueChange = { onChange(it.take(128)) },
        label = { Text(label) },
        singleLine = true,
        visualTransformation = PasswordVisualTransformation(),
    )
}
