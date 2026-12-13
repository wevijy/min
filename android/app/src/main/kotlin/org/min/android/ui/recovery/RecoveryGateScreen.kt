// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.recovery

import android.util.Base64
import org.min.android.ui.theme.MinSpacing
import androidx.compose.foundation.background
import androidx.compose.foundation.verticalScroll
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.material3.Button
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.semantics.liveRegion
import androidx.compose.ui.semantics.LiveRegionMode
import androidx.compose.ui.unit.dp
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.min.android.security.AppLockCrypto
import org.min.android.security.IdentityDek
import org.min.android.security.PrefsWriteFailed
import timber.log.Timber
import org.min.android.MinApp
import org.min.android.R
import android.content.Context
import androidx.compose.material3.TextButton
import androidx.compose.ui.platform.LocalResources
import org.min.android.recovery.wipeAllData
import org.min.android.ui.backup.BackupNote
import org.min.android.ui.backup.BackupNoteText
import org.min.android.ui.backup.rememberRestoreFlow
import org.min.android.ui.components.SecretField
import org.min.android.ui.components.ConfirmStopDialog
import org.min.android.ui.components.DialogGhostButton
import org.min.android.ui.components.DialogPrimaryButton
import org.min.android.ui.components.MinDialog
import org.min.android.recovery.RecoverySession
import org.min.android.di.AppContainer
import org.min.android.ui.components.MinIcons
import org.min.android.ui.components.SecretOnScreen
import org.min.android.ui.theme.minColors

/**
 * IDEXPORT #1 — re-auth screen (B2). Covers the WHOLE UI while
 * `RecoverySession.requires == true` (after a logout). MainActivity
 * puts this gate BEFORE the APPLOCK LockGate (recovery is more fundamental:
 * no DEK → the node does not work → the PIN is not relevant).
 *
 * Success: FFI `recoveryUnwrapDek` → DEK → [IdentityDek.store] (re-wrap
 * with the live Keystore master, B2 invariant: the DEK is byte-identical) →
 * [RecoverySession.completeReauth] (clear the flag) → auto-unlock APPLOCK
 * ([AppContainer.setUnlocked] — the recovery password is strictly stronger than
 * a 4–12-digit PIN) → [onReauthed] (Activity: startNodeService+bind).
 *
 * Throttle = [RecoverySession.throttledReauth] along the curve
 * [AppLockCrypto.throttleDelayMs]; the counter is persistent (TASK-213: in
 * `remember` it was reset by an app restart). Threat model: blob
 * Argon2id+Keystore-sealed; the throttle only slows runtime brute force.
 *
 * Honest: there is NO recovery of the password itself — forgetting it = no login,
 * but messages survive (SEC-1 encrypts them separately).
 */
@Composable
fun RecoveryGateScreen(
    session: RecoverySession,
    onReauthed: () -> Unit,
    wipeAll: ((Context) -> Boolean)? = null,
) {
    SecretOnScreen() // TASK-194: the recovery password is typed here
    val ctx = LocalContext.current
    val scope = rememberCoroutineScope()
    var pw by remember { mutableStateOf("") }
    val resources = LocalResources.current
    var forgot by remember { mutableStateOf(ForgotStage.NONE) }
    var restoreNote by remember { mutableStateOf<BackupNote?>(null) }
    // TASK-562: a restore from a backup file replaces the account the gate
    // guards; once it applied, the gate has nothing left to ask.
    val restore = rememberRestoreFlow(
        onNote = { restoreNote = it },
        onRestored = {
            session.completeReauth()
            AppContainer.setUnlocked(true)
            onReauthed()
        },
    )
    var failed by remember { mutableIntStateOf(session.reauthFailures()) }
    var lockRemaining by remember { mutableIntStateOf(0) }
    var error by remember { mutableStateOf(false) }
    var writeFailed by remember { mutableStateOf(false) }
    // TASK-697: the recovery blob is a newer Min's; no password opens it here.
    var newer by remember { mutableStateOf(false) }
    var busy by remember { mutableStateOf(false) }

    LaunchedEffect(lockRemaining) {
        if (lockRemaining > 0) {
            delay(1000)
            lockRemaining -= 1
        }
    }
    val locked = lockRemaining > 0

    fun submit() {
        val blobB64 = session.recoveryBlob() ?: return
        busy = true
        // The pause itself runs inside throttledReauth; the UI only shows it.
        val d = (AppLockCrypto.throttleDelayMs(failed) / 1000).toInt()
        if (d > 0) lockRemaining = d
        val password = pw
        scope.launch {
            writeFailed = false
            // TASK-538: a count the disk refused runs no attempt (fail closed).
            val dek = try {
                session.throttledReauth {
                    try {
                        withContext(Dispatchers.IO) {
                            val blob = Base64.decode(blobB64, Base64.NO_WRAP)
                            MinApp.from(ctx).nodeRepository.recoveryUnwrapDek(blob, password)
                        }
                    } catch (e: Exception) {
                        // Any FFI error = "wrong password" (S2 From mapping),
                        // but a newer Min's blob says so (TASK-697).
                        newer = org.min.android.service.needsNewerApp(e)
                        null
                    }
                }
            } catch (e: PrefsWriteFailed) {
                Timber.w(e, "recovery: attempt refused, the counter was not written")
                writeFailed = true
                busy = false
                return@launch
            }
            if (dek == null) {
                failed = session.reauthFailures()
                error = true
                pw = ""
                busy = false
                return@launch
            }
            // Re-wrap under the live Keystore master BEFORE clearing the flag: a crash
            // in between → next boot shows RecoveryGate again, the store is idempotent.
            withContext(Dispatchers.IO) { IdentityDek.store(ctx, dek) }
            session.completeReauth()
            AppContainer.setUnlocked(true) // recovery > PIN → auto-unlock APPLOCK
            // SEC-9: the recovery path also revives the DEK on the Rust side (in parallel
            // with PIN unlock in MainActivity.onUnlocked). The freshly stored
            // dek is used directly — a repeat IdentityDek.load is the same
            // byte for byte.
            MinApp.from(ctx).unlockNodeDekAsync(dek)
            onReauthed()
        }
    }

    // TASK-555: it scrolls — at a large font, or with the keyboard up, the
    // button went below the screen with no way to reach it.
    Column(
        modifier = Modifier
            .fillMaxSize()
            .background(MaterialTheme.colorScheme.background)
            .verticalScroll(rememberScrollState())
            .padding(horizontal = MinSpacing.s32),
        horizontalAlignment = Alignment.CenterHorizontally,
        verticalArrangement = Arrangement.Center,
    ) {
        Icon(
            MinIcons.Shield,
            contentDescription = null,
            tint = MaterialTheme.colorScheme.primary,
            modifier = Modifier.size(48.dp),
        )
        Spacer(Modifier.height(MinSpacing.s16))
        Text(
            stringResource(R.string.recovery_gate_title),
            color = MaterialTheme.colorScheme.onBackground,
            style = MaterialTheme.typography.titleLarge,
        )
        Spacer(Modifier.height(MinSpacing.s8))
        Text(
            stringResource(R.string.recovery_gate_hint),
            color = MaterialTheme.minColors.text3,
            style = MaterialTheme.typography.bodySmall,
        )
        Spacer(Modifier.height(MinSpacing.s24))
        // TASK-719 (design audit №15): with an eye to check what was typed.
        // [SecretField] keeps `KEY-MATERIAL-TO-IME-NO-PASSWORD-KEYBOARD`.
        SecretField(
            value = pw,
            onValueChange = {
                pw = it
                error = false
            },
            label = stringResource(R.string.recovery_pw_label),
            enabled = !locked && !busy,
        )
        Spacer(Modifier.height(MinSpacing.s12))
        val status = when {
            locked -> stringResource(R.string.applock_locked_for, lockRemaining)
            writeFailed -> stringResource(R.string.applock_write_failed)
            error && newer -> stringResource(R.string.err_needs_newer_app)
            error -> stringResource(R.string.recovery_wrong)
            else -> " "
        }
        Text(
            status,
            // TASK-719 (design audit №17): a refusal in the error colour, as every field error.
            color = if (locked || error || writeFailed) MaterialTheme.colorScheme.error
            else MaterialTheme.colorScheme.onBackground,
            style = MaterialTheme.typography.bodyMedium,
            // TASK-555: a wrong password or the wait is announced, not only drawn.
            modifier = Modifier.semantics { liveRegion = LiveRegionMode.Polite },
        )
        Spacer(Modifier.height(MinSpacing.s16))
        // TASK-719 (design audit №11): a restore from a file in progress turns
        // the button off too, and the gate shows that it is working.
        Button(
            onClick = { submit() },
            enabled = !locked && !busy && !restore.busy && pw.isNotEmpty(),
            modifier = Modifier.fillMaxWidth(),
        ) {
            // №39: this is a sign-in, not an unlock of the app lock.
            Text(stringResource(if (busy) R.string.backup_checking else R.string.recovery_sign_in))
        }
        if (restore.busy) {
            Spacer(Modifier.height(MinSpacing.s12))
            CircularProgressIndicator(modifier = Modifier.size(24.dp), strokeWidth = 2.dp)
        }
        // TASK-562: the gate covers the whole app; without this it was a dead end.
        TextButton(onClick = { forgot = ForgotStage.CHOICE }, enabled = !busy && !restore.busy) {
            Text(stringResource(R.string.recovery_forgot))
        }
        restoreNote?.let { BackupNoteText(it) }
    }

    when (forgot) {
        ForgotStage.CHOICE -> MinDialog(
            onDismissRequest = { forgot = ForgotStage.NONE },
            title = { Text(stringResource(R.string.recovery_forgot_title)) },
            text = { Text(stringResource(R.string.recovery_forgot_body)) },
            confirmButton = {
                DialogPrimaryButton(onClick = {
                    forgot = ForgotStage.NONE
                    restoreNote = null
                    restore.start()
                }) { Text(stringResource(R.string.recovery_forgot_restore)) }
            },
            dismissButton = {
                DialogGhostButton(stop = true, onClick = { forgot = ForgotStage.WIPE }) {
                    Text(stringResource(R.string.recovery_forgot_wipe))
                }
            },
        )
        // The confirmation repeats the action and what it costs (`ux-ui` copy.md).
        ForgotStage.WIPE -> ConfirmStopDialog(
            title = stringResource(R.string.wipe_all_title),
            body = stringResource(R.string.wipe_all_body),
            confirmLabel = stringResource(R.string.wipe_all_confirm),
            onConfirm = {
                forgot = ForgotStage.NONE
                if (!(wipeAll ?: ::wipeAllData)(ctx)) {
                    restoreNote = BackupNote(resources.getString(R.string.wipe_all_failed), failed = true)
                }
            },
            onDismiss = { forgot = ForgotStage.NONE },
        )
        ForgotStage.NONE -> Unit
    }
}

private enum class ForgotStage { NONE, CHOICE, WIPE }
