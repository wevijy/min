// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.applock

import androidx.biometric.BiometricManager
import org.min.android.ui.theme.MinSpacing
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Switch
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
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import android.widget.Toast
import androidx.compose.ui.semantics.LiveRegionMode
import androidx.compose.ui.semantics.liveRegion
import androidx.compose.ui.semantics.semantics
import org.min.android.security.AppLockCrypto
import org.min.android.security.AppLockVault
import org.min.android.MinApp
import org.min.android.R
import org.min.android.ui.components.SecretField
import org.min.android.ui.components.DialogGhostButton
import org.min.android.ui.components.DialogPrimaryButton
import org.min.android.ui.components.MinDialog
import org.min.android.ui.components.MinRow
import org.min.android.ui.components.switchRow
import org.min.android.ui.components.ScreenHeader
import org.min.android.ui.recovery.RecoveryStep
import org.min.android.ui.recovery.recoveryStep
import org.min.android.ui.theme.minColors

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
        Column(
            modifier = Modifier
                .verticalScroll(rememberScrollState())
                .background(MaterialTheme.colorScheme.surface),
        ) {
            // TASK-190: the row is the switch (one focus stop, role and state);
            // the Switch inside only draws.
            MinRow(
                title = stringResource(R.string.applock_enable),
                modifier = Modifier.switchRow(on = enabled) {
                    if (enabled) showDisable = true else showSet = true
                },
                subtitle = stringResource(R.string.applock_enable_sub),
                right = { Switch(checked = enabled, onCheckedChange = null) },
            )
            if (enabled) {
                MinRow(
                    title = stringResource(R.string.applock_change),
                    onClick = { showChangeVerify = true },
                )
            }
            // FT-6: the biometric row is ALWAYS visible (discoverability), but
            // it is enabled only when a PIN is set AND the hardware is available.
            // Otherwise it is disabled with a hint about WHY (not silently hidden).
            val bioToggleEnabled = enabled && biometricAvailable
            MinRow(
                title = stringResource(R.string.applock_biometric),
                modifier = Modifier.switchRow(on = bio, enabled = bioToggleEnabled) { on ->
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
                                Toast.makeText(ctx, step.notice, Toast.LENGTH_LONG).show()
                            } else {
                                bio = vault.isBiometricEnabled()
                            }
                        }
                    }
                },
                subtitle = stringResource(
                    when {
                        !enabled -> R.string.applock_biometric_needs_pin
                        !biometricAvailable -> R.string.applock_biometric_unavailable
                        else -> R.string.applock_biometric_sub
                    },
                ),
                right = {
                    Switch(checked = bio, enabled = bioToggleEnabled, onCheckedChange = null)
                },
            )
        }
        Text(
            stringResource(R.string.applock_footer),
            color = MaterialTheme.minColors.text3,
            style = MaterialTheme.typography.bodySmall,
            modifier = Modifier.padding(MinSpacing.s16),
        )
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
                Text(
                    err,
                    color = MaterialTheme.minColors.warn,
                    style = MaterialTheme.typography.bodySmall,
                    modifier = Modifier.semantics { liveRegion = LiveRegionMode.Polite },
                )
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
                Text(stringResource(android.R.string.cancel))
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
                if (err != null) {
                    Text(
                        stringResource(err),
                        color = MaterialTheme.minColors.warn,
                        style = MaterialTheme.typography.bodySmall,
                    )
                }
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
                Text(stringResource(android.R.string.cancel))
            }
        },
    )
}

/** A PIN field: digits only, at most 12, on the digit keyboard ([SecretField], full width — audit №16). */
@Composable
private fun NumberField(value: String, onChange: (String) -> Unit, label: String) {
    SecretField(value, { s -> onChange(s.filter { it.isDigit() }.take(12)) }, label, digits = true)
}
