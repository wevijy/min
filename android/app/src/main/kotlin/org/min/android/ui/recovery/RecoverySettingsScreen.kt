// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.recovery

import android.util.Base64
import androidx.annotation.StringRes
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.min.android.security.IdentityDek
import org.min.android.MainActivity
import org.min.android.MinApp
import org.min.android.R
import org.min.android.recovery.BackupPasswordPolicy
import org.min.android.recovery.RecoverySession
import org.min.android.service.newerAppNotice
import org.min.android.ui.components.SecretField
import org.min.android.ui.components.DialogGhostButton
import org.min.android.ui.components.DialogPrimaryButton
import org.min.android.ui.components.MinDialog
import org.min.android.ui.components.AttentionCard
import org.min.android.ui.components.MinIcons
import org.min.android.ui.components.SettingsGroup
import org.min.android.ui.components.SettingsRow
import org.min.android.ui.components.Trailing
import org.min.android.ui.components.ScreenHeader
import org.min.android.ui.settings.Setting
import org.min.android.ui.settings.settingTag
import org.min.android.ui.theme.MinPreviewSurface
import org.min.android.ui.theme.MinPreviews
import org.min.android.ui.theme.minColors
import org.min.android.ui.takeWithoutSplitting
import timber.log.Timber

/**
 * IDEXPORT #1 — the recovery-password settings. Set/Change = wrap the current
 * DEK ([IdentityDek.load], the node is running ⇒ the DEK is in place) under the new
 * password + an atomic [RecoverySession.persistPassword]. "Log out" (only
 * if a password is set, Fork C) = `recoverySession.logout()` (atomically
 * flag+wipe `sec1_dek_*`) → ACTION_STOP Service → `resetNode()`;
 * `requires` StateFlow → MainActivity itself recomposes into RecoveryGate.
 */
@Composable
fun RecoverySettingsScreen(
    onBack: () -> Unit,
    /** TASK-563: came from the "Log out" row — the confirmation opens at once when a password exists. */
    startLogout: Boolean = false,
) {
    val ctx = LocalContext.current
    val app = remember { MinApp.from(ctx) }
    val session = remember { app.recoverySession }

    var isSet by remember { mutableStateOf(session.isSet()) }
    // TASK-719 (design audit №13): "Log out" without a password opened this
    // screen and stopped there. Now it says why a password comes first, and
    // once it is set the log-out goes on.
    var logoutPending by remember { mutableStateOf(startLogout && !session.isSet()) }
    var showSet by remember { mutableStateOf(logoutPending) }
    var showLogout by remember { mutableStateOf(startLogout && session.isSet()) }
    var wrongSecret by remember { mutableStateOf(false) }
    var busy by remember { mutableStateOf(false) }
    var failure by remember { mutableStateOf<Int?>(null) }
    val scope = rememberCoroutineScope()

    fun persist(password: String, current: String) {
        // `RECOVERY-PASSWORD-KDF-ON-MAIN-THREAD`: here the opening of the
        // Keystore (GCM unwrap of the DEK) and Argon2id `m=19456 KiB, t=2, p=1`
        // (`crates/min-crypto/src/recovery.rs`) went synchronously — right on the UI thread. The
        // mirror
        // path of checking the same password (`RecoveryGateScreen`) has long done this
        // on `Dispatchers.IO`: the right shape is known to the project and was
        // applied at one site out of two.
        if (busy) return
        busy = true
        failure = null
        scope.launch {
            val step = saveAccountPassword(
                session,
                password,
                current,
                load = { IdentityDek.load(ctx) },
                // Argon2id: off the main dispatcher where the policy test can see it.
                wrap = { dek, pw -> withContext(Dispatchers.IO) { app.nodeRepository.recoveryWrapDek(dek, pw) } },
            )
            busy = false
            when (step) {
                RecoveryStep.Done -> {
                    isSet = true
                    showSet = false
                    if (logoutPending) {
                        logoutPending = false
                        showLogout = true
                    }
                }
                RecoveryStep.WrongSecret -> wrongSecret = true
                is RecoveryStep.Failed -> failure = step.notice
            }
        }
    }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .background(MaterialTheme.colorScheme.background),
    ) {
        ScreenHeader(title = stringResource(R.string.recovery_title), onBack = onBack)
        RecoveryOptions(
            isSet = isSet,
            onSet = { wrongSecret = false; failure = null; showSet = true },
        )
    }

    if (showSet) {
        PasswordSetDialog(
            title = stringResource(
                if (isSet) R.string.recovery_change_title else R.string.recovery_set_title,
            ),
            proof = session.proof(),
            // TASK-569: a copy made before keeps the password it was locked with.
            note = when {
                logoutPending -> stringResource(R.string.recovery_logout_needs_password)
                isSet -> stringResource(R.string.recovery_change_note)
                else -> null
            },
            wrongSecret = wrongSecret,
            failure = failure,
            onEdit = { wrongSecret = false },
            onConfirm = ::persist,
            onDismiss = {
                showSet = false
                logoutPending = false
            },
            busy = busy,
        )
    }

    if (showLogout) {
        var pw by remember { mutableStateOf("") }
        // TASK-719 (design audit №12): while the log-out runs the dialog does
        // not close, says it is working and takes no Cancel.
        MinDialog(
            onDismissRequest = { showLogout = false },
            secure = true, // TASK-194
            dismissible = !busy,
            title = { Text(stringResource(R.string.recovery_logout_title)) },
            text = {
                Column {
                    Text(stringResource(R.string.recovery_logout_body))
                    PasswordField(
                        pw,
                        { pw = it; wrongSecret = false },
                        stringResource(R.string.recovery_pw_current),
                    )
                    WrongSecret(wrongSecret, R.string.recovery_wrong)
                    failure?.let { WrongSecret(shown = true, message = it) }
                }
            },
            confirmButton = {
                DialogPrimaryButton(stop = true, enabled = pw.isNotEmpty() && !busy, onClick = {
                    busy = true
                    failure = null
                    scope.launch {
                        // Seq (advisor): (1) atomic prefs write + emit(true),
                        // only after the password opens the blob (TASK-211).
                        // TASK-533: a step that throws is shown, not thrown.
                        val step = recoveryStep(R.string.recovery_logout_failed) { session.logout(pw) }
                        busy = false
                        when (step) {
                            RecoveryStep.Done -> Unit
                            RecoveryStep.WrongSecret -> {
                                wrongSecret = true
                                return@launch
                            }
                            is RecoveryStep.Failed -> {
                                failure = step.notice
                                return@launch
                            }
                        }
                        showLogout = false
                        // (3)+(4) the teardown is centralized in the Activity (the owner
                        // bind-lifecycle): stop+unbind → Service onDestroy →
                        // the old Arc<NodeApi> is dropped (Rust Drop zeroes
                        // the DEK + stops the runtime). Without unbind the bound Service is NOT
                        // destroyed by stopSelf() → on re-auth a stale Service
                        // with a stopped node would hang around. The pattern
                        // `(ctx as? MainActivity)` = like applyScreenSecurity.
                        (ctx as? MainActivity)?.onRecoveryLogout()
                    }
                }) {
                    Text(
                        stringResource(if (busy) R.string.recovery_logout_busy else R.string.recovery_logout_confirm),
                    )
                }
            },
            dismissButton = {
                DialogGhostButton(enabled = !busy, onClick = { showLogout = false }) {
                    Text(stringResource(android.R.string.cancel))
                }
            },
        )
    }
}

/**
 * The body of the screen under its header: what can be done with the password now.
 * TASK-549: with no password yet, the one thing to do is to set it, so it is
 * a button in view under a plain-words reason, not a settings row about
 * logging out, which does not exist until a password does.
 * TASK-674 (1.1): logging out is one row, on Account; it opens this screen
 * with the confirmation up, so the second "Log out" here is gone.
 */
@Composable
internal fun RecoveryOptions(isSet: Boolean, onSet: () -> Unit) {
    // TASK-675 (1): on cards of the settings kit, as the screens around it.
    Column(modifier = Modifier.verticalScroll(rememberScrollState())) {
        if (!isSet) {
            AttentionCard(
                icon = MinIcons.Key,
                title = stringResource(R.string.recovery_intro_title),
                body = stringResource(R.string.recovery_intro_body),
                action = stringResource(R.string.recovery_set),
                onAction = onSet,
            )
        } else {
            SettingsGroup(footer = stringResource(R.string.recovery_footer)) {
                SettingsRow(
                    title = stringResource(R.string.recovery_change),
                    modifier = Modifier.settingTag(Setting.CHANGE_PASSWORD),
                    icon = MinIcons.Key,
                    trailing = Trailing.Chevron,
                    onClick = onSet,
                )
            }
        }
    }
}

/** Both states of the screen, under its header. */
@MinPreviews
@Composable
private fun RecoveryOptionsPreview() {
    MinPreviewSurface {
        Column {
            ScreenHeader(title = stringResource(R.string.recovery_title), onBack = {})
            RecoveryOptions(isSet = false, onSet = {})
            RecoveryOptions(isSet = true, onSet = {})
        }
    }
}

@Composable
private fun WrongSecret(shown: Boolean, message: Int) {
    if (!shown) return
    Text(
        stringResource(message),
        color = MaterialTheme.minColors.warn,
        style = MaterialTheme.typography.bodySmall,
    )
}

/**
 * TASK-569: makes [password] the account password — the device key sealed
 * under it — once [current] passes [RecoverySession.authenticate]. Settings
 * and the export share it: one password signs in after a logout and locks
 * the backup. TASK-522/533: a failed seal or write is a notice
 * ([RecoveryStep.Failed]), not an exception.
 */
internal suspend fun saveAccountPassword(
    session: RecoverySession,
    password: String,
    current: String,
    load: () -> ByteArray?,
    wrap: suspend (ByteArray, String) -> ByteArray,
): RecoveryStep {
    val sealed = withContext(Dispatchers.IO) { sealCurrentDek(password, load, wrap) }
    val blob = when (sealed) {
        is RecoveryWrap.Sealed -> sealed.blob
        is RecoveryWrap.Failed -> return RecoveryStep.Failed(sealed.notice)
    }
    // TASK-211: the current secret is checked inside the session.
    return recoveryStep(R.string.recovery_save_failed) {
        session.persistPassword(Base64.encodeToString(blob, Base64.NO_WRAP), current)
    }
}

/** TASK-522: what sealing the device key under a new recovery password gave. */
internal sealed interface RecoveryWrap {
    /** The key sealed under the password: the blob to persist. */
    class Sealed(val blob: ByteArray) : RecoveryWrap

    /** Nothing sealed; [notice] says why, in the dialog. */
    data class Failed(@StringRes val notice: Int) : RecoveryWrap
}

/**
 * TASK-522: seals the device key ([load]) under [password] with [wrap] and
 * zeroes the key after (KEY-MATERIAL-NOT-ZEROED-ON-KOTLIN-SIDE). A key that
 * is missing or cannot be read, and a wrap that throws, come back as
 * [RecoveryWrap.Failed]: the wrap used to throw out of `scope.launch` and
 * take the app down, and a missing key ended the attempt without a word.
 */
internal suspend fun sealCurrentDek(
    password: String,
    load: () -> ByteArray?,
    wrap: suspend (ByteArray, String) -> ByteArray,
): RecoveryWrap {
    val dek = try {
        load()
    } catch (e: Exception) {
        // Keystore: a GeneralSecurityException, or a ProviderException.
        Timber.w(e, "recovery: the device key could not be read")
        null
    } ?: return RecoveryWrap.Failed(R.string.recovery_key_unavailable)
    return try {
        RecoveryWrap.Sealed(wrap(dek, password))
    } catch (e: CancellationException) {
        throw e
    } catch (e: Exception) {
        Timber.w(e, "recovery: sealing the device key failed")
        RecoveryWrap.Failed(R.string.recovery_wrap_failed)
    } finally {
        dek.fill(0)
    }
}

/** TASK-533: what a step of the recovery session (a password write or a logout) gave. */
internal sealed interface RecoveryStep {
    /** The step is written. */
    data object Done : RecoveryStep

    /** The secret shown did not open; nothing written. */
    data object WrongSecret : RecoveryStep

    /** The step failed; [notice] says so in the dialog. */
    data class Failed(@StringRes val notice: Int) : RecoveryStep
}

/**
 * TASK-533: runs a step of the recovery session ([RecoverySession.persistPassword],
 * [RecoverySession.logout]); `false` is a wrong secret. A step that throws —
 * the Keystore refusing to seal the blob on its way into the prefs — comes
 * back as [RecoveryStep.Failed] with [failed], not as an exception out of
 * `scope.launch` (the class of TASK-522). Cancellation passes through.
 * TASK-538: a write the disk refused throws too
 * ([org.min.android.security.PrefsWriteFailed]), and
 * the app-lock settings run their steps through here as well.
 */
internal suspend fun recoveryStep(@StringRes failed: Int, step: suspend () -> Boolean): RecoveryStep =
    try {
        if (step()) RecoveryStep.Done else RecoveryStep.WrongSecret
    } catch (e: CancellationException) {
        throw e
    } catch (e: Exception) {
        Timber.w(e, "recovery: the session step failed")
        // TASK-697: a recovery blob a newer Min wrote asks to update Min.
        RecoveryStep.Failed(newerAppNotice(e, failed))
    }

/** Input of a new recovery password + confirmation (policy + match). */
@Composable
internal fun PasswordSetDialog(
    title: String,
    proof: RecoverySession.Proof,
    note: String? = null,
    wrongSecret: Boolean,
    @StringRes failure: Int?,
    onEdit: () -> Unit,
    onConfirm: (password: String, current: String) -> Unit,
    onDismiss: () -> Unit,
    busy: Boolean = false,
) {
    var current by remember { mutableStateOf("") }
    var pw by remember { mutableStateOf("") }
    var confirm by remember { mutableStateOf("") }
    // TASK-558: rules are said after the press; while Argon2id runs the
    // dialog says it is saving and takes no second press or dismissal.
    var tried by remember { mutableStateOf(false) }
    // TASK-569: the account password locks the backup too, so it meets the
    // backup's rule.
    val policyOk = BackupPasswordPolicy.isValid(pw)
    val match = pw == confirm
    MinDialog(
        onDismissRequest = onDismiss,
        secure = true, // TASK-194
        dismissible = !busy,
        discardGuard = current.isNotEmpty() || pw.isNotEmpty() || confirm.isNotEmpty(),
        title = { Text(title) },
        text = {
            Column {
                Text(
                    stringResource(R.string.backup_pw_hint),
                    color = MaterialTheme.minColors.text3,
                    style = MaterialTheme.typography.bodySmall,
                )
                note?.let {
                    Text(it, color = MaterialTheme.minColors.text3, style = MaterialTheme.typography.bodySmall)
                }
                // TASK-211: whoever changes the password shows the secret that
                // guards it now — the old password, else the app-lock PIN.
                if (proof != RecoverySession.Proof.NONE) {
                    val pin = proof == RecoverySession.Proof.PIN
                    PasswordField(
                        current,
                        { current = it; onEdit() },
                        stringResource(if (pin) R.string.applock_pin_current else R.string.recovery_pw_current),
                        digits = pin,
                    )
                    WrongSecret(wrongSecret, if (pin) R.string.applock_wrong_pin else R.string.recovery_wrong)
                }
                PasswordField(pw, { pw = it }, stringResource(R.string.recovery_pw_label))
                PasswordField(
                    confirm,
                    { confirm = it },
                    stringResource(R.string.recovery_pw_confirm),
                )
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
                failure?.let { WrongSecret(shown = true, message = it) }
            }
        },
        confirmButton = {
            val currentOk = proof == RecoverySession.Proof.NONE || current.isNotEmpty()
            DialogPrimaryButton(enabled = !busy, onClick = {
                tried = true
                if (policyOk && match && currentOk) onConfirm(pw, current)
            }) {
                Text(stringResource(if (busy) R.string.form_saving else R.string.applock_save))
            }
        },
        dismissButton = {
            DialogGhostButton(enabled = !busy, onClick = onDismiss) {
                Text(stringResource(android.R.string.cancel))
            }
        },
    )
}

/** A password field of this screen; [digits] — the app-lock PIN (TASK-719, design audit №15). */
@Composable
private fun PasswordField(value: String, onChange: (String) -> Unit, label: String, digits: Boolean = false) {
    SecretField(value, { onChange(it.takeWithoutSplitting(64)) }, label, digits = digits)
}
