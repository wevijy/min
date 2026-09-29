// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.backup

import androidx.biometric.BiometricManager
import androidx.biometric.BiometricPrompt
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import androidx.compose.ui.window.Dialog
import androidx.compose.ui.window.DialogProperties
import androidx.compose.ui.window.SecureFlagPolicy
import androidx.core.content.ContextCompat
import androidx.fragment.app.FragmentActivity
import androidx.lifecycle.viewmodel.compose.viewModel
import kotlinx.coroutines.launch
import org.min.android.AppLockCrypto
import org.min.android.AppLockVault
import org.min.android.MinApp
import org.min.android.R
import org.min.android.SensitiveClipboard
import org.min.android.ui.components.DialogGhostButton
import org.min.android.ui.components.DialogPrimaryButton
import org.min.android.ui.components.MinDialog
import org.min.android.ui.components.MinIcons
import org.min.android.ui.identity.IdentityViewModel
import org.min.android.ui.identity.MnemonicUi
import org.min.android.ui.theme.minColors
import timber.log.Timber

/**
 * Карточка backup-фразы в «Резервная копия». Перенесена сюда из
 * `IdentityScreen` (аккаунт): фраза — это recovery-секрет, её место рядом с
 * экспортом/импортом бэкапа, а не в карточке профиля.
 *
 * U6 FT-3 (SECURITY P1): при включённом app-lock показ фразы идёт через
 * [BackupGateDialog] (свежая верификация PIN/биометрии, без disable-эскейпа).
 * Замок выключен → прямой [IdentityViewModel.revealMnemonic].
 * VM переиспользуется через [viewModel] — фраза read-only из sealed-entropy,
 * отдельный инстанс безопасен.
 *
 * `APPLOCK-FORGOT-PIN-DISABLES-SEED-PHRASE-GATE`: третье состояние —
 * [AppLockVault.SecretAccess.DENIED]. Гейт спрашивал `vault.isEnabled()`, а
 * «Забыли PIN?» на экране-замке снимал ровно этот флаг, поэтому один тап на
 * соседнем экране выдавал мнемонику. Решение принимает
 * [AppLockVault.secretAccess], метка сброса переживает снятие замка.
 */
@Composable
fun BackupPhraseCard(vm: IdentityViewModel = viewModel()) {
    val mnem by vm.mnemonic.collectAsState()
    val ctx = LocalContext.current
    val vault = remember { AppLockVault.real(MinApp.from(ctx).prefs) }
    var showGate by rememberSaveable { mutableStateOf(false) }
    var showDenied by rememberSaveable { mutableStateOf(false) }

    val shown = mnem
    if (shown is MnemonicUi.Shown) {
        MnemonicDialog(
            phrase = shown.phrase,
            onCopy = { SensitiveClipboard.copy(ctx, it) },
            onDismiss = { vm.hideMnemonic() },
        )
    }
    Column(
        modifier = Modifier
            .fillMaxWidth()
            .background(MaterialTheme.colorScheme.surface)
            .padding(16.dp),
    ) {
        Text(
            stringResource(R.string.id_backup_phrase).uppercase(),
            color = MaterialTheme.minColors.text2,
            style = MaterialTheme.typography.labelMedium,
        )
        Spacer(Modifier.height(8.dp))
        Button(
            onClick = {
                // `APPLOCK-FORGOT-PIN-DISABLES-SEED-PHRASE-GATE`: решение принимает
                // vault, а не `isEnabled()`. Прежнее условие снималось одним тапом
                // «Забыли PIN?» на экране-замке — тот выключал ровно этот флаг.
                when (vault.secretAccess()) {
                    AppLockVault.SecretAccess.GATED -> showGate = true
                    AppLockVault.SecretAccess.DENIED -> showDenied = true
                    AppLockVault.SecretAccess.OPEN -> vm.revealMnemonic()
                }
            },
            modifier = Modifier.fillMaxWidth(),
            shape = RoundedCornerShape(10.dp),
            colors = ButtonDefaults.buttonColors(
                containerColor = MaterialTheme.minColors.surface2,
                contentColor = MaterialTheme.colorScheme.onSurface,
            ),
        ) {
            Icon(MinIcons.Eye, contentDescription = null, modifier = Modifier.height(16.dp))
            Spacer(Modifier.width(6.dp))
            Text(stringResource(R.string.id_show), style = MaterialTheme.typography.labelLarge)
        }
        if (mnem is MnemonicUi.Unavailable) {
            Spacer(Modifier.height(8.dp))
            Text(
                stringResource(R.string.id_backup_unavailable),
                color = MaterialTheme.minColors.text2,
                style = MaterialTheme.typography.bodySmall,
            )
        }
        Spacer(Modifier.height(12.dp))
        Row(horizontalArrangement = Arrangement.spacedBy(10.dp)) {
            Text("⚠️", style = MaterialTheme.typography.bodySmall)
            Text(
                stringResource(R.string.id_backup_warn),
                color = MaterialTheme.minColors.text2,
                style = MaterialTheme.typography.bodySmall,
            )
        }
    }
    if (showGate) {
        BackupGateDialog(
            vault = vault,
            onSuccess = {
                showGate = false
                vm.revealMnemonic()
            },
            onDismiss = { showGate = false },
        )
    }
    if (showDenied) {
        MinDialog(
            onDismissRequest = { showDenied = false },
            title = { Text(stringResource(R.string.id_gate_denied_title)) },
            text = { Text(stringResource(R.string.id_gate_denied_body)) },
            confirmButton = {
                DialogGhostButton(onClick = { showDenied = false }) {
                    Text(stringResource(R.string.close))
                }
            },
        )
    }
}

@Composable
private fun MnemonicDialog(
    phrase: String,
    onCopy: (String) -> Unit,
    onDismiss: () -> Unit,
) {
    val words = phrase.split(" ").filter { it.isNotBlank() }
    val half = (words.size + 1) / 2
    Dialog(
        onDismissRequest = onDismiss,
        // TASK-194: the phrase is on screen; a dialog is a window of its own.
        properties = DialogProperties(securePolicy = SecureFlagPolicy.SecureOn),
    ) {
        androidx.compose.material3.Surface(
            shape = RoundedCornerShape(20.dp),
            color = MaterialTheme.colorScheme.surface,
        ) {
            Column(
                modifier = Modifier.padding(20.dp),
                horizontalAlignment = Alignment.CenterHorizontally,
            ) {
                Text(
                    stringResource(R.string.id_backup_phrase),
                    color = MaterialTheme.colorScheme.onSurface,
                    style = MaterialTheme.typography.titleLarge,
                )
                Spacer(Modifier.height(14.dp))
                Row(horizontalArrangement = Arrangement.spacedBy(16.dp)) {
                    listOf(words.take(half), words.drop(half)).forEachIndexed { col, group ->
                        Column {
                            group.forEachIndexed { i, w ->
                                Text(
                                    text = "${col * half + i + 1}. $w",
                                    color = MaterialTheme.colorScheme.onSurface,
                                    fontFamily = FontFamily.Monospace,
                                    // SEC-17 UI: 24-слов фраза = меньший размер чтобы влезло.
                                    style = if (words.size > 12) MaterialTheme.typography.bodyMedium
                                            else MaterialTheme.typography.bodyLarge,
                                    modifier = Modifier.padding(vertical = 3.dp),
                                )
                            }
                        }
                    }
                }
                Spacer(Modifier.height(12.dp))
                Text(
                    stringResource(R.string.id_backup_warn),
                    color = MaterialTheme.minColors.text2,
                    style = MaterialTheme.typography.bodySmall,
                    textAlign = TextAlign.Center,
                )
                Spacer(Modifier.height(12.dp))
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    TextButton(onClick = { onCopy(phrase) }) {
                        Text(
                            stringResource(R.string.id_copy),
                            color = MaterialTheme.colorScheme.primary,
                        )
                    }
                    TextButton(onClick = onDismiss) {
                        Text(
                            stringResource(R.string.close),
                            color = MaterialTheme.colorScheme.primary,
                        )
                    }
                }
            }
        }
    }
}

/**
 * U6 FT-3 (SECURITY P1): шлюз перед показом backup-фразы при включённом
 * app-lock. Реюзает подход `LockGateScreen` (suspend [AppLockVault.verify]
 * с встроенным throttle + опциональный [BiometricPrompt]), но БЕЗ
 * «Забыли PIN?»/disable-эскейпа: единственные выходы наружу — успешный
 * `verify()` ИЛИ успешная биометрия. Отмена просто закрывает диалог
 * (фраза не показывается). [verify] — suspend, кнопка заблокирована
 * во время in-flight (не плодим параллельные попытки).
 */
@Composable
private fun BackupGateDialog(
    vault: AppLockVault,
    onSuccess: () -> Unit,
    onDismiss: () -> Unit,
) {
    val ctx = LocalContext.current
    var pin by remember { mutableStateOf("") }
    var wrong by remember { mutableStateOf(false) }
    var inFlight by remember { mutableStateOf(false) }
    val scope = rememberCoroutineScope()

    val bioTitle = stringResource(R.string.id_gate_title)
    val bioCancel = stringResource(R.string.close)
    val bioOk = remember {
        vault.isBiometricEnabled() &&
            BiometricManager.from(ctx).canAuthenticate(
                BiometricManager.Authenticators.BIOMETRIC_WEAK,
            ) == BiometricManager.BIOMETRIC_SUCCESS
    }
    fun promptBiometric() {
        val activity = ctx as? FragmentActivity ?: run {
            Timber.w("ID-GATE: biometric ctx is not FragmentActivity — PIN fallback")
            return
        }
        val prompt = BiometricPrompt(
            activity,
            ContextCompat.getMainExecutor(ctx),
            object : BiometricPrompt.AuthenticationCallback() {
                override fun onAuthenticationSucceeded(
                    result: BiometricPrompt.AuthenticationResult,
                ) = onSuccess()
            },
        )
        prompt.authenticate(
            BiometricPrompt.PromptInfo.Builder()
                .setTitle(bioTitle)
                .setNegativeButtonText(bioCancel)
                .setAllowedAuthenticators(BiometricManager.Authenticators.BIOMETRIC_WEAK)
                .build(),
        )
    }
    LaunchedEffect(Unit) { if (bioOk) promptBiometric() }

    MinDialog(
        onDismissRequest = onDismiss,
        title = { Text(stringResource(R.string.id_gate_title)) },
        text = {
            Column {
                Text(
                    stringResource(R.string.id_gate_sub),
                    color = MaterialTheme.minColors.text2,
                    style = MaterialTheme.typography.bodyMedium,
                )
                Spacer(Modifier.height(12.dp))
                OutlinedTextField(
                    value = pin,
                    onValueChange = { s ->
                        pin = s.filter { it.isDigit() }.take(12)
                        wrong = false
                    },
                    label = { Text(stringResource(R.string.applock_enter_pin)) },
                    singleLine = true,
                    visualTransformation = PasswordVisualTransformation(),
                    keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.NumberPassword),
                )
                if (wrong) {
                    Text(
                        stringResource(R.string.applock_wrong_pin),
                        color = MaterialTheme.minColors.warn,
                        style = MaterialTheme.typography.bodySmall,
                    )
                }
                if (bioOk) {
                    TextButton(onClick = { promptBiometric() }) {
                        Text(
                            stringResource(R.string.applock_biometric_use),
                            color = MaterialTheme.colorScheme.primary,
                        )
                    }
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
                            if (vault.verify(pin)) onSuccess() else {
                                wrong = true
                                pin = ""
                            }
                        } finally {
                            inFlight = false
                        }
                    }
                },
            ) { Text(stringResource(R.string.applock_unlock)) }
        },
        dismissButton = {
            DialogGhostButton(onClick = onDismiss) {
                Text(stringResource(android.R.string.cancel))
            }
        },
    )
}
