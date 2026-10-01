// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.backup

import android.content.ContentResolver
import android.content.Intent
import android.net.Uri
import android.provider.DocumentsContract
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
import org.min.android.BackupPasswordPolicy
import org.min.android.BackupRestore
import org.min.android.IdentityDek
import org.min.android.MainActivity
import org.min.android.MinApp
import org.min.android.R
import org.min.android.RecoverySession
import org.min.android.AppLockVault
import org.min.android.ui.components.DialogGhostButton
import org.min.android.ui.components.DialogPrimaryButton
import org.min.android.ui.components.MinDialog
import org.min.android.ui.components.MinRow
import org.min.android.ui.components.ScreenHeader
import org.min.android.ui.theme.minColors
import uniffi.min_ffi.BackupContent
import java.io.File
import timber.log.Timber

/**
 * `BACKUP-IMPORT-CAP-EXCEEDS-DEVICE-MEMORY` — потолок на читаемый backup-файл
 * выводится из кучи процесса, а не из литерала.
 *
 * Прежний потолок был плоские 256 МиБ. Куча приложения Android без
 * `largeHeap` — порядка 128–512 МиБ (и меньше на старых устройствах), а путь
 * чтения держит файл в памяти не в одном экземпляре: растущий буфер
 * [java.io.ByteArrayOutputStream] удваивается (до 2× на момент копирования)
 * и `toByteArray()` делает третий, после чего массив уходит в
 * `backupImportParse` рядом с разобранным `BackupContent`. То есть файл в
 * четверть гигабайта убивал процесс `OutOfMemoryError` задолго до того, как
 * потолок срабатывал, — «отказ по превышению» не наступал никогда.
 *
 * [BACKUP_HEAP_DIVISOR] — не замер, а заложенный запас: множитель пиковых
 * копий на пути чтения не измерен (в plain-JVM его нечем снять), поэтому
 * делитель взят с запасом над видимыми в коде тремя. Закрывается замером
 * `Debug.getNativeHeapAllocatedSize()` / heap-dump'ом на устройстве, когда
 * такой прогон появится; до тех пор величина заявлена как оценка.
 */
internal const val BACKUP_HEAP_DIVISOR = 8L

/** Верхняя граница: больше этого backup не бывает даже на «толстой» куче. */
internal const val BACKUP_CAP_CEILING_BYTES = 64L * 1024 * 1024

/** Нижняя граница: на самой тощей куче восстановление всё же должно идти. */
internal const val BACKUP_CAP_FLOOR_BYTES = 4L * 1024 * 1024

/** Потолок для этой кучи. [maxHeapBytes] = `Runtime.getRuntime().maxMemory()`. */
internal fun backupCapBytes(maxHeapBytes: Long): Long =
    (maxHeapBytes / BACKUP_HEAP_DIVISOR)
        .coerceIn(BACKUP_CAP_FLOOR_BYTES, BACKUP_CAP_CEILING_BYTES)

/**
 * IDEXPORT #3-S3 — экран backup. **Экспорт:** обязательный
 * acknowledge (в т.ч. «пароль невосстановим») + (если задан
 * recovery-пароль #1) проверка его перед выдачей файла →
 * backup-пароль по политике → SAF-файл. **Импорт:** SAF-файл → пароль И
 * слова (оба обязательны) → M2 fingerprint-сверка →
 * Refuse если аккаунт уже есть (только явная «Стереть и восстановить»
 * с двойным подтверждением). Brick-критичная последовательность —
 * [BackupRestore] (advisor-чекпоинт).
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
        if (uri == null) return@rememberLauncherForActivityResult
        if (bytes == null) {
            // TASK-190: the screen was recreated while the picker was open and
            // the backup it held is gone; say so, and remove the empty file
            // the picker has already created.
            discardDocument(ctx.contentResolver, uri)
            note = BackupNote(resources.getString(R.string.backup_export_fail), failed = true)
            return@rememberLauncherForActivityResult
        }
        runCatching {
            ctx.contentResolver.openOutputStream(uri)?.use { it.write(bytes) }
                ?: error("no output stream")
        }.onSuccess { note = BackupNote(resources.getString(R.string.backup_exported), failed = false) }
            .onFailure {
                Timber.w(it, "backup export write failed")
                // TASK-190: a half-written backup file is worse than none.
                discardDocument(ctx.contentResolver, uri)
                note = BackupNote(resources.getString(R.string.backup_export_fail), failed = true)
            }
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
            val file = File(dir, resources.getString(R.string.backup_save_name))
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
                Intent.createChooser(send, resources.getString(R.string.backup_share_chooser))
                    .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK),
            )
        }.onFailure { note = BackupNote(resources.getString(R.string.backup_share_fail), failed = true) }
    }

    fun produceAndDeliver(passphrase: String) {
        busy = true
        scope.launch {
            val result = withContext(Dispatchers.IO) {
                runCatching {
                    val dek = IdentityDek.load(ctx)
                        ?: error("no device DEK")
                    // KEY-MATERIAL-NOT-ZEROED-ON-KOTLIN-SIDE: backupExport —
                    // синхронный FFI-вызов, безопасно занулить сразу после.
                    try {
                        app.nodeRepository.backupExport(
                            app.filesDir.absolutePath,
                            app.activeIdentity ?: error("no active identity"),
                            dek,
                            passphrase,
                        )
                    } finally {
                        dek.fill(0)
                    }
                }
            }
            busy = false
            result.onSuccess { bytes ->
                when (exportMode) {
                    ExportMode.SAVE -> {
                        exportBytes = bytes
                        saveLauncher.launch(resources.getString(R.string.backup_save_name))
                    }
                    ExportMode.SHARE -> shareViaProvider(bytes)
                }
            }.onFailure { note = BackupNote(resources.getString(R.string.backup_export_fail), failed = true) }
        }
    }

    // ── Import pipeline state ──
    var importSecret by remember { mutableStateOf(false) }
    var importBlob by remember { mutableStateOf<ByteArray?>(null) }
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
                note = BackupNote(resources.getString(R.string.backup_too_big), failed = true)
            } else {
                importBlob = bytes
                importSecret = true
            }
        }
    }

    fun runRestore(content: BackupContent) {
        // TASK-190: one restore at a time. The confirm dialog closes at once;
        // a second Proceed would apply `content` after the first run zeroed it.
        if (busy) return
        busy = true
        parsed = null
        scope.launchRestore(
            // A: teardown узла на main (владелец bind-lifecycle = Activity;
            // unbind/stopService — как onRecoveryLogout, НЕ из IO-потока).
            teardown = { (ctx as? MainActivity)?.onRestoreTeardown() },
            apply = { withContext(Dispatchers.IO) {
                // B′+B: снять указатели (atomic) и УНЕСТИ identity-файлы в
                // staging, а не удалить — `RESTORE-WIPES-BEFORE-APPLY-NO-ROLLBACK`.
                val point = BackupRestore.stageForRestore(app.filesDir, store)
                // Прежний DEK — часть точки отката: шаг C его перезаписывает,
                // а без него возвращённые файлы прежнего аккаунта нечем
                // расшифровать (SEC-1). `clearForRestore` ключи DEK не
                // трогает, поэтому читается он здесь, уже после staging.
                val previousDek = runCatching { IdentityDek.load(ctx) }.getOrNull()
                // KEY-MATERIAL-NOT-ZEROED-ON-KOTLIN-SIDE: previousDek и
                // content.{dek,entropy,db} используются только внутри этого
                // блока (последний читатель — rollback в onFailure) — занулить
                // все четыре сразу после, а не полагаться на `parsed = null`
                // (та лишь роняет ссылку на content, байты GC не трогает).
                try {
                    runCatching {
                        // C: backup-DEK под живой Keystore-мастер (handoff).
                        IdentityDek.store(ctx, content.dek)
                        // D: записать identity (db→seed→identity-ПОСЛЕДНИМ).
                        app.nodeRepository.backupImportApply(app.filesDir.absolutePath, content, true)
                        // E: указать восстановленный аккаунт (atomic).
                        BackupRestore.finalizeRestore(store, content.name)
                    }.onSuccess {
                        BackupRestore.discardRestorePoint(point)
                    }.onFailure {
                        // C или D упали ⇒ нового аккаунта нет. Вернуть прежний.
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
                // F: свежий Service+NodeApi (getOrCreate загрузит backup-DEK).
                app.resetNode()
                (ctx as? MainActivity)?.onOnboardingComplete()
                note = BackupNote(resources.getString(R.string.backup_restored), failed = false)
            } else {
                // Откат вернул прежний аккаунт и указатели, но узел уже снят
                // шагом A — поднять заново, иначе «неудача» выглядит как
                // потеря аккаунта, которой больше нет.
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
            // Backup-фраза — перенесена из IdentityScreen (аккаунт). Это
            // recovery-секрет, место рядом с экспортом/импортом бэкапа.
            BackupPhraseCard()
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
    if (importSecret) {
        SecretDialog(
            onSubmit = { pass, words ->
                importSecret = false
                val blob = importBlob ?: return@SecretDialog
                busy = true
                scope.launch {
                    val res = withContext(Dispatchers.IO) {
                        runCatching { app.nodeRepository.backupImportParse(blob, pass, words) }
                    }
                    busy = false
                    res.onSuccess { parsed = it }
                        .onFailure { note = BackupNote(resources.getString(R.string.backup_bad), failed = true) }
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

/**
 * Runs a restore that must finish once it has started (TASK-190). [teardown]
 * takes the node down, so a screen scope cancelled mid-way (Back, leaving the
 * screen) must not strand it: the sequence runs non-cancellable and [finish]
 * always brings the node back. If the scope is cancelled before the job
 * starts, none of it runs.
 */
internal fun CoroutineScope.launchRestore(
    teardown: () -> Unit,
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

/** SAVE = SAF CreateDocument (на диск); SHARE = FileProvider + ACTION_SEND. */
private enum class ExportMode { SAVE, SHARE }

/**
 * Читать поток с потолком [cap] (по умолчанию — [backupCapBytes] от кучи
 * процесса); превышение → `null`.
 *
 * Потолок проверяется ДО записи в буфер: иначе последний прочитанный кусок
 * успел бы удвоить буфер ровно на границе.
 */
internal fun readCapped(
    input: java.io.InputStream,
    cap: Long = backupCapBytes(Runtime.getRuntime().maxMemory()),
): ByteArray? {
    val buf = java.io.ByteArrayOutputStream()
    val chunk = ByteArray(64 * 1024)
    var total = 0L
    while (true) {
        val n = input.read(chunk)
        if (n < 0) break
        total += n
        if (total > cap) return null
        buf.write(chunk, 0, n)
    }
    return buf.toByteArray()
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
    val policyOk = BackupPasswordPolicy.isValid(pw)
    val match = pw == confirm
    MinDialog(
        onDismissRequest = onDismiss,
        secure = true, // TASK-194
        title = { Text(stringResource(R.string.backup_pw_title)) },
        text = {
            Column {
                // Замер: счётчик классов пропускает «Пароль123!» (≈10 минут
                // перебора на ферме), а длинную фразу из слов — не пропускает
                // без цифры. Подсказка ведёт туда, где стойкость реальна.
                Text(
                    stringResource(R.string.backup_pw_hint),
                    color = MaterialTheme.minColors.text3,
                    style = MaterialTheme.typography.bodySmall,
                )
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
            DialogPrimaryButton(enabled = policyOk && match, onClick = { onConfirm(pw) }) {
                Text(stringResource(R.string.applock_save))
            }
        },
        dismissButton = {
            DialogGhostButton(onClick = onDismiss) { Text(stringResource(android.R.string.cancel)) }
        },
    )
}

@Composable
private fun SecretDialog(onSubmit: (String, String) -> Unit, onDismiss: () -> Unit) {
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
                    onValueChange = { words = it.take(256) },
                    label = { Text(stringResource(R.string.backup_mnem_label)) },
                    singleLine = false,
                    maxLines = 6,
                    // `KEY-MATERIAL-TO-IME-NO-PASSWORD-KEYBOARD`: BIP39-фраза —
                    // мастер-секрет identity, а поле не имело ни маскировки, ни
                    // keyboardOptions вовсе: слова уезжали в словарь клавиатуры.
                    // Маскировку не ставим намеренно — 24 слова вслепую не
                    // вводятся, — но обучение IME отключаем.
                    keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Password),
                )
            }
        },
        confirmButton = {
            DialogPrimaryButton(
                enabled = pass.isNotBlank() && words.isNotBlank(),
                onClick = { onSubmit(pass, words.trim()) },
            ) { Text(stringResource(R.string.backup_open)) }
        },
        dismissButton = {
            DialogGhostButton(onClick = onDismiss) { Text(stringResource(android.R.string.cancel)) }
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
        onValueChange = { onChange(it.take(128)) },
        label = { Text(label) },
        singleLine = true,
        visualTransformation = PasswordVisualTransformation(),
        // `KEY-MATERIAL-TO-IME-NO-PASSWORD-KEYBOARD`: маскировка — это только
        // отрисовка; отключить обучение IME просит TYPE_TEXT_VARIATION_PASSWORD,
        // который выставляет keyboardType. Через это поле проходят и
        // backup-пароль, и recovery-пароль.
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
