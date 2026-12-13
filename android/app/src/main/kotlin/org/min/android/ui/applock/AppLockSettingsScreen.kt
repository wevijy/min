// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.applock

import org.min.android.ui.components.MinNotices

import org.min.android.ui.components.FieldError

import androidx.biometric.BiometricManager

import org.min.android.ui.theme.MinSpacing

import androidx.compose.foundation.background

import androidx.compose.foundation.layout.Column

import androidx.compose.foundation.layout.fillMaxSize

import androidx.compose.foundation.layout.padding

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

import kotlinx.coroutines.Dispatchers

import kotlinx.coroutines.launch

import kotlinx.coroutines.withContext

import androidx.compose.ui.Modifier

import androidx.compose.ui.platform.LocalContext

import androidx.compose.ui.platform.LocalResources

import androidx.compose.ui.res.stringResource

import org.min.android.security.AppLockCrypto

import org.min.android.security.AppLockVault

import org.min.android.MinApp

import org.min.android.R

import org.min.android.ui.components.SecretField

import org.min.android.ui.components.DialogGhostButton

import org.min.android.ui.components.DialogPrimaryButton

import org.min.android.ui.components.MinDialog

import org.min.android.ui.components.ScreenHeader

import org.min.android.ui.components.Choice

import org.min.android.ui.components.ChoiceValueRow

import org.min.android.ui.components.InfoCard

import org.min.android.ui.components.MinIcons

import org.min.android.ui.components.SettingsGroup

import org.min.android.ui.components.SettingsRow

import org.min.android.ui.components.Trailing

import org.min.android.ui.settings.Setting

import org.min.android.ui.settings.settingTag

import org.min.android.MainActivity

import org.min.android.security.ScreenSecurityPolicy

import org.min.android.security.SensitiveClipboard

import android.os.Build

import org.min.android.ui.recovery.RecoveryStep

import org.min.android.ui.recovery.recoveryStep


/**
 * MSGR-APPLOCK A4 — lock settings. Atomic enable flow (advisor):
 * the "Enable" toggle does NOT persist `enabled=true` itself; it opens
 * the PIN setup; the lock is enabled ONLY together with writing the PIN
 * ([AppLockVault.setPin] = one atomic write). Otherwise a race:
 * enabled-without-PIN ⇒ permanent lockout / bypass.
 */
@Composable
fun AppLockSettingsScreen(onBack: () -> Unit) {
    val ctx = LocalContext.current
    val resources = LocalResources.current
    val vault = remember { AppLockVault.real(MinApp.from(ctx).prefs) }

    var enabled by remember { mutableStateOf(vault.isEnabled()) }
    var bio by remember { mutableStateOf(vault.isBiometricEnabled()) }
    var showSet by remember { mutableStateOf(false) }
    var showChangeVerify by remember { mutableStateOf(false) }
    var showChangeNew by remember { mutableStateOf(false) }
    var showDisable by remember { mutableStateOf(false) }
    var showBioVerify by remember { mutableStateOf(false) }
    val pinScope = rememberCoroutineScope()

    // TASK-538: a PIN the disk refused stays in the dialog as a refusal, not "set".
    suspend fun savePin(pin: String): RecoveryStep =
        recoveryStep(R.string.applock_save_failed) {
            // TASK-190: PBKDF2 (100k iterations) off the main thread.
            withContext(Dispatchers.Default) { vault.setPin(pin) } // atomic: cred + enabled
            true
        }

    val biometricAvailable = remember {
        BiometricManager.from(ctx).canAuthenticate(
            GATE_BIOMETRICS,
        ) == BiometricManager.BIOMETRIC_SUCCESS
    }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .background(MaterialTheme.colorScheme.background),
    ) {
        ScreenHeader(title = stringResource(R.string.applock_title), onBack = onBack)
        Column(modifier = Modifier.verticalScroll(rememberScrollState())) {
            SettingsGroup(footer = stringResource(R.string.applock_footer)) {
                // TASK-190: the row is the switch (one focus stop, role and state).
                SettingsRow(
                    title = stringResource(R.string.applock_enable),
                    subtitle = stringResource(R.string.applock_enable_sub),
                    icon = MinIcons.Lock,
                    trailing = Trailing.Switch(enabled),
                    onToggle = { if (enabled) showDisable = true else showSet = true },
                )
                if (enabled) {
                    SettingsRow(
                        title = stringResource(R.string.applock_change),
                        icon = MinIcons.Key,
                        trailing = Trailing.Chevron,
                        onClick = { showChangeVerify = true },
                    )
                }
                // FT-6: the biometric row is ALWAYS visible (discoverability), but
                // it is enabled only when a PIN is set AND the hardware is available.
                // Otherwise it is disabled with a hint about WHY (not silently hidden).
                val bioToggleEnabled = enabled && biometricAvailable
                SettingsRow(
                    title = stringResource(R.string.applock_biometric),
                    subtitle = stringResource(
                        when {
                            !enabled -> R.string.applock_biometric_needs_pin
                            !biometricAvailable -> R.string.applock_biometric_unavailable
                            else -> R.string.applock_biometric_sub
                        },
                    ),
                    icon = MinIcons.Eye,
                    trailing = Trailing.Switch(bio),
                    enabled = bioToggleEnabled,
                    onToggle = { on ->
                        // TASK-210: turning it on costs the PIN.
                        if (on) {
                            showBioVerify = true
                        } else {
                            // TASK-538: a write the disk refused leaves biometrics on and says so.
                            pinScope.launch {
                                val step = recoveryStep(R.string.applock_save_failed) {
                                    vault.disableBiometric()
                                    true
                                }
                                if (step is RecoveryStep.Failed) {
                                    // TASK-719 (design audit №7): a Min snackbar, not a system toast.
                                    MinNotices.say(resources.getString(step.notice))
                                } else {
                                    bio = vault.isBiometricEnabled()
                                }
                            }
                        }
                    },
                )
            }
            // TASK-720: what this phone shows and keeps — moved here from Privacy.
            ThisPhoneGroup(lockOn = enabled)
        }
    }

    // PIN setup (enable flow): atomically enables the lock.
    if (showSet) {
        PinSetDialog(
            title = stringResource(R.string.applock_set_title),
            save = ::savePin,
            onSaved = {
                enabled = true
                showSet = false
            },
            onDismiss = { showSet = false },
        )
    }

    // PIN change: verify the current one, then enter the new one.
    if (showChangeVerify) {
        PinVerifyDialog(
            title = stringResource(R.string.applock_change_verify),
            verify = vault::verify,
            onSuccess = {
                showChangeVerify = false
                showChangeNew = true
            },
            onDismiss = { showChangeVerify = false },
        )
    }
    if (showChangeNew) {
        PinSetDialog(
            title = stringResource(R.string.applock_change_new),
            save = ::savePin,
            onSaved = { showChangeNew = false },
            onDismiss = { showChangeNew = false },
        )
    }

    // TASK-210: the lock comes off only with the current PIN.
    if (showDisable) {
        PinVerifyDialog(
            title = stringResource(R.string.applock_disable_title),
            verify = vault::disable,
            onSuccess = {
                enabled = false
                bio = false
                showDisable = false
            },
            onDismiss = { showDisable = false },
            body = stringResource(R.string.applock_disable_body),
            confirmLabel = stringResource(R.string.applock_disable_confirm),
        )
    }
    if (showBioVerify) {
        PinVerifyDialog(
            title = stringResource(R.string.applock_biometric),
            verify = vault::enableBiometric,
            onSuccess = {
                bio = vault.isBiometricEnabled()
                showBioVerify = false
            },
            onDismiss = { showBioVerify = false },
        )
    }
}

/**
 * Hiding this phone's screen (SCRSEC-2 B) and how long the clipboard keeps
 * a copy (TASK-595). TASK-720: moved here from Privacy; [lockOn] is the
 * live state of the lock above, which hides the screen below Android 13.
 */
@Composable
private fun ThisPhoneGroup(lockOn: Boolean) {
    val ctx = LocalContext.current
    val app = remember { MinApp.from(ctx) }
    var selfScr by remember { mutableStateOf(app.selfScreenSecurity) }
    // TASK-576: below Android 13 the lock hides the screen whatever the toggle says.
    val lockHides = ScreenSecurityPolicy.lockHidesScreen(lockOn, Build.VERSION.SDK_INT)
    // TASK-595: how long a copied message, link or phrase stays on the clipboard.
    var clipClear by remember { mutableStateOf(SensitiveClipboard.clearAfter(ctx)) }
    SettingsGroup(label = stringResource(R.string.privacy_sec_lock)) {
        SettingsRow(
            title = stringResource(R.string.s_scrsec),
            modifier = Modifier.settingTag(Setting.HIDE_SCREEN),
            subtitle = stringResource(if (lockHides && !selfScr) R.string.s_scrsec_lock_sub else R.string.s_scrsec_sub),
            icon = MinIcons.Phone,
            trailing = Trailing.Switch(selfScr),
            info = InfoCard(
                MinIcons.Phone,
                R.string.s_scrsec,
                listOf(R.string.s_scrsec_info_1, R.string.s_scrsec_info_2),
                note = R.string.s_scrsec_info_note,
            ),
            onToggle = { on ->
                // B: the local FLAG_SECURE — applied at once (the window base).
                app.selfScreenSecurity = on
                (ctx as? MainActivity)?.setScreenSecure(false)
                selfScr = on
            },
        )
        ChoiceValueRow(
            title = stringResource(R.string.s_clip_clear),
            modifier = Modifier.settingTag(Setting.CLEAR_CLIPBOARD),
            icon = MinIcons.Clipboard,
            sheetSubtitle = stringResource(R.string.s_clip_clear_sheet),
            choices = listOf(
                Choice(stringResource(R.string.s_clip_clear_30s)),
                Choice(stringResource(R.string.s_clip_clear_1m)),
            ),
            selected = SensitiveClipboard.CLEAR_AFTER_CHOICES.indexOf(clipClear),
            onSelect = { i ->
                val chosen = SensitiveClipboard.CLEAR_AFTER_CHOICES[i]
                app.clipboardClearSeconds = chosen.seconds.toInt()
                clipClear = chosen
            },
        )
    }
}

/**
 * Dialog for entering a new PIN with confirmation (policy + match).
 * TASK-558: [save] runs here, so the dialog shows it is working (the PIN
 * goes through PBKDF2) and takes no second press or dismissal meanwhile; a
 * rule the PIN breaks is said after the press, not from the first digit.
 * A failed [save] (TASK-538) stays in place as its notice.
 */
@Composable
internal fun PinSetDialog(
    title: String,
    save: suspend (String) -> RecoveryStep,
    onSaved: () -> Unit,
    onDismiss: () -> Unit,
) {
    var pin by remember { mutableStateOf("") }
    var confirm by remember { mutableStateOf("") }
    var tried by remember { mutableStateOf(false) }
    var saving by remember { mutableStateOf(false) }
    var failure by remember { mutableStateOf<Int?>(null) }
    val scope = rememberCoroutineScope()
    val policyOk = AppLockCrypto.isValidPin(pin)
    val match = pin == confirm
    MinDialog(
        onDismissRequest = onDismiss,
        // TASK-719 (design audit №15): a new PIN is typed here; kept off screen recordings.
        secure = true,
        dismissible = !saving,
        discardGuard = pin.isNotEmpty() || confirm.isNotEmpty(),
        title = { Text(title) },
        text = {
            Column {
                NumberField(pin, { pin = it }, stringResource(R.string.applock_pin_new))
                NumberField(confirm, { confirm = it }, stringResource(R.string.applock_pin_confirm))
                val err = when {
                    tried && !policyOk -> stringResource(R.string.applock_pin_policy)
                    tried && !match -> stringResource(R.string.applock_pin_mismatch)
                    failure != null -> stringResource(failure!!)
                    else -> " "
                }
                FieldError(err)
            }
        },
        confirmButton = {
            DialogPrimaryButton(
                enabled = !saving,
                onClick = {
                    tried = true
                    if (saving || !policyOk || !match) return@DialogPrimaryButton
                    saving = true
                    failure = null
                    scope.launch {
                        try {
                            when (val step = save(pin)) {
                                RecoveryStep.Done -> onSaved()
                                is RecoveryStep.Failed -> failure = step.notice
                                RecoveryStep.WrongSecret -> Unit
                            }
                        } finally {
                            saving = false
                        }
                    }
                },
            ) {
                Text(stringResource(if (saving) R.string.form_saving else R.string.applock_save))
            }
        },
        dismissButton = {
            DialogGhostButton(enabled = !saving, onClick = onDismiss) {
                Text(stringResource(R.string.cancel))
            }
        },
    )
}

/**
 * Dialog for verifying the current PIN (for changing it). BUG-NEW-5: [verify] —
 * is suspend, the throttle is applied inside [AppLockVault.verify], and the button
 * is disabled during an in-flight check so as not to spawn parallel
 * attempts.
 */
@Composable
private fun PinVerifyDialog(
    title: String,
    verify: suspend (String) -> Boolean,
    onSuccess: () -> Unit,
    onDismiss: () -> Unit,
    body: String? = null,
    confirmLabel: String? = null,
) {
    var pin by remember { mutableStateOf("") }
    var wrong by remember { mutableStateOf(false) }
    var tooShort by remember { mutableStateOf(false) }
    var failure by remember { mutableStateOf<Int?>(null) }
    var inFlight by remember { mutableStateOf(false) }
    val scope = rememberCoroutineScope()
    // TASK-719 (design audit №12, №15): kept off screen recordings, and
    // while the check runs it neither closes nor takes Cancel.
    MinDialog(
        onDismissRequest = onDismiss,
        secure = true,
        dismissible = !inFlight,
        title = { Text(title) },
        text = {
            Column {
                body?.let { Text(it, modifier = Modifier.padding(bottom = MinSpacing.s8)) }
                NumberField(pin, {
                    pin = it
                    wrong = false
                    tooShort = false
                }, stringResource(R.string.applock_pin_current))
                val err = when {
                    wrong -> R.string.applock_wrong_pin
                    tooShort -> R.string.applock_pin_policy
                    else -> failure
                }
                if (err != null) FieldError(stringResource(err))
            }
        },
        confirmButton = {
            DialogPrimaryButton(
                enabled = !inFlight,
                onClick = {
                    if (inFlight) return@DialogPrimaryButton
                    // TASK-558: a PIN too short to be one is said, not a grey button.
                    if (!AppLockCrypto.isValidPin(pin)) {
                        tooShort = true
                        return@DialogPrimaryButton
                    }
                    inFlight = true
                    scope.launch {
                        try {
                            failure = null
                            // TASK-538: a lock off or biometrics on that the disk
                            // refused is shown, not reported as done.
                            when (val step = recoveryStep(R.string.applock_write_failed) { verify(pin) }) {
                                RecoveryStep.Done -> onSuccess()
                                RecoveryStep.WrongSecret -> wrong = true
                                is RecoveryStep.Failed -> failure = step.notice
                            }
                        } finally {
                            inFlight = false
                        }
                    }
                },
            ) {
                // TASK-558: the check (and its throttle pause) shows as work.
                Text(if (inFlight) stringResource(R.string.applock_checking) else confirmLabel ?: stringResource(R.string.applock_continue))
            }
        },
        dismissButton = {
            DialogGhostButton(enabled = !inFlight, onClick = onDismiss) {
                Text(stringResource(R.string.cancel))
            }
        },
    )
}

/** A PIN field: digits only, at most 12, on the digit keyboard ([SecretField], full width — audit №16). */
@Composable
private fun NumberField(value: String, onChange: (String) -> Unit, label: String) {
    SecretField(value, { s -> onChange(s.filter { it.isDigit() }.take(12)) }, label, digits = true)
}
