// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.applock

import androidx.biometric.BiometricManager
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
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
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.unit.dp
import org.min.android.AppLockCrypto
import org.min.android.AppLockVault
import org.min.android.MinApp
import org.min.android.R
import org.min.android.ui.components.DialogGhostButton
import org.min.android.ui.components.DialogPrimaryButton
import org.min.android.ui.components.MinDialog
import org.min.android.ui.components.MinRow
import org.min.android.ui.components.switchRow
import org.min.android.ui.components.ScreenHeader
import org.min.android.ui.theme.minColors

/**
 * MSGR-APPLOCK A4 — настройки замка. Атомарный enable-flow (advisor):
 * тоггл «Включить» НЕ persist'ит `enabled=true` сам — он открывает
 * PIN-set; замок включается ТОЛЬКО вместе с записью PIN
 * ([AppLockVault.setPin] = один atomic write). Иначе race:
 * enabled-без-PIN ⇒ вечный lockout / bypass.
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
    var bioError by remember { mutableStateOf<String?>(null) }
    val pinScope = rememberCoroutineScope()

    val biometricAvailable = remember {
        BiometricManager.from(ctx).canAuthenticate(
            BiometricManager.Authenticators.BIOMETRIC_WEAK,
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
            // FT-6: биометрия-строка ВСЕГДА видима (обнаружимость), но
            // включается только при заданном PIN И доступном железе.
            // Иначе disabled с подсказкой ПОЧЕМУ (не молчаливо скрыта).
            val bioToggleEnabled = enabled && biometricAvailable
            MinRow(
                title = stringResource(R.string.applock_biometric),
                modifier = Modifier.switchRow(on = bio, enabled = bioToggleEnabled) { on ->
                    // TASK-210: turning it on costs the PIN.
                    if (on) {
                        showBioVerify = true
                    } else {
                        vault.disableBiometric()
                        bio = vault.isBiometricEnabled()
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
            modifier = Modifier.padding(16.dp),
        )
    }

    // Установка PIN (enable-flow): атомарно включает замок.
    if (showSet) {
        PinSetDialog(
            title = stringResource(R.string.applock_set_title),
            onConfirm = { pin ->
                // TASK-190: PBKDF2 (100k iterations) off the main thread.
                pinScope.launch {
                    withContext(Dispatchers.Default) { vault.setPin(pin) } // atomic: cred + enabled
                    enabled = true
                    showSet = false
                }
            },
            onDismiss = { showSet = false },
        )
    }

    // Смена PIN: verify текущего → ввод нового.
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
            onConfirm = { pin ->
                pinScope.launch {
                    withContext(Dispatchers.Default) { vault.setPin(pin) }
                    showChangeNew = false
                }
            },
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

    bioError?.let { msg ->
        MinDialog(
            onDismissRequest = { bioError = null },
            confirmButton = {
                DialogPrimaryButton(onClick = { bioError = null }) {
                    Text(stringResource(android.R.string.ok))
                }
            },
            text = { Text(msg) },
        )
    }
}

/** Диалог ввода нового PIN с подтверждением (политика + совпадение). */
@Composable
private fun PinSetDialog(
    title: String,
    onConfirm: (String) -> Unit,
    onDismiss: () -> Unit,
) {
    var pin by remember { mutableStateOf("") }
    var confirm by remember { mutableStateOf("") }
    val policyOk = AppLockCrypto.isValidPin(pin)
    val match = pin == confirm
    val canOk = policyOk && match
    MinDialog(
        onDismissRequest = onDismiss,
        title = { Text(title) },
        text = {
            Column {
                NumberField(pin, { pin = it }, stringResource(R.string.applock_pin_new))
                NumberField(confirm, { confirm = it }, stringResource(R.string.applock_pin_confirm))
                val err = when {
                    pin.isEmpty() -> " "
                    !policyOk -> stringResource(R.string.applock_pin_policy)
                    !match -> stringResource(R.string.applock_pin_mismatch)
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
            DialogPrimaryButton(enabled = canOk, onClick = { onConfirm(pin) }) {
                Text(stringResource(R.string.applock_save))
            }
        },
        dismissButton = {
            DialogGhostButton(onClick = onDismiss) {
                Text(stringResource(android.R.string.cancel))
            }
        },
    )
}

/**
 * Диалог проверки текущего PIN (для смены). BUG-NEW-5: [verify] —
 * suspend, throttle применяется внутри [AppLockVault.verify], кнопка
 * заблокирована во время in-flight проверки чтобы не плодить параллельные
 * попытки.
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
    var inFlight by remember { mutableStateOf(false) }
    val scope = rememberCoroutineScope()
    MinDialog(
        onDismissRequest = onDismiss,
        title = { Text(title) },
        text = {
            Column {
                body?.let { Text(it, modifier = Modifier.padding(bottom = 8.dp)) }
                NumberField(pin, {
                    pin = it
                    wrong = false
                }, stringResource(R.string.applock_pin_current))
                if (wrong) {
                    Text(
                        stringResource(R.string.applock_wrong_pin),
                        color = MaterialTheme.minColors.warn,
                        style = MaterialTheme.typography.bodySmall,
                    )
                }
            }
        },
        confirmButton = {
            DialogPrimaryButton(
                enabled = AppLockCrypto.isValidPin(pin) && !inFlight,
                onClick = {
                    if (inFlight) return@DialogPrimaryButton
                    inFlight = true
                    scope.launch {
                        try {
                            if (verify(pin)) onSuccess() else wrong = true
                        } finally {
                            inFlight = false
                        }
                    }
                },
            ) { Text(confirmLabel ?: stringResource(R.string.applock_continue)) }
        },
        dismissButton = {
            DialogGhostButton(onClick = onDismiss) {
                Text(stringResource(android.R.string.cancel))
            }
        },
    )
}

@Composable
private fun NumberField(value: String, onChange: (String) -> Unit, label: String) {
    OutlinedTextField(
        value = value,
        onValueChange = { s -> onChange(s.filter { it.isDigit() }.take(12)) },
        label = { Text(label) },
        singleLine = true,
        visualTransformation = PasswordVisualTransformation(),
        keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.NumberPassword),
    )
}
