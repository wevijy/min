// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.backup

import org.min.android.ui.theme.TabularFigures
import androidx.biometric.BiometricManager
import org.min.android.ui.theme.MinSpacing
import androidx.biometric.BiometricPrompt
import androidx.compose.foundation.background
import org.min.android.ui.settings.settingTag
import org.min.android.ui.settings.Setting
import org.min.android.ui.components.SettingsGroup
import org.min.android.ui.components.ScreenHeader
import androidx.compose.foundation.verticalScroll
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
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
import org.min.android.ui.onboarding.PhraseCheckDialog
import org.min.android.ui.onboarding.PhraseCheckFlag
import org.min.android.ui.applock.GATE_BIOMETRICS
import org.min.android.security.AppLockCrypto
import org.min.android.security.AppLockVault
import org.min.android.MinApp
import org.min.android.R
import org.min.android.ui.components.DialogGhostButton
import org.min.android.ui.components.DialogPrimaryButton
import org.min.android.ui.components.MinDialog
import org.min.android.ui.components.MinIcons
import org.min.android.ui.components.SecretCopyButton
import org.min.android.ui.identity.IdentityViewModel
import org.min.android.ui.identity.MnemonicUi
import org.min.android.ui.theme.MinPreviewSurface
import org.min.android.ui.theme.MinPreviews
import org.min.android.ui.theme.MinShapes
import org.min.android.ui.theme.minColors
import timber.log.Timber

/**
 * TASK-674 (1.1): the recovery phrase on a screen of its own, opened from
 * the "Recovery phrase" row of Account and from the hub's reminder card. It
 * shows what the card inside Backup showed — the phrase behind its gate, and
 * the check while one is pending.
 */
@Composable
fun RecoveryPhraseScreen(onBack: () -> Unit) {
    Column(
        modifier = Modifier
            .fillMaxSize()
            .background(MaterialTheme.colorScheme.background),
    ) {
        ScreenHeader(title = stringResource(R.string.id_backup_phrase), onBack = onBack)
        Column(modifier = Modifier.verticalScroll(rememberScrollState())) {
            SettingsGroup {
                BackupPhraseCard(modifier = Modifier.settingTag(Setting.SHOW_PHRASE), labelled = false)
            }
        }
    }
}

/**
 * Backup-phrase card in "Backup". Moved here from
 * `IdentityScreen` (account): the phrase is a recovery secret, and it belongs next to the
 * backup export/import, not in the profile card.
 *
 * U6 FT-3 (SECURITY P1): with app lock enabled, the phrase is shown through
 * [BackupGateDialog] (fresh PIN/biometric verification, no disable escape).
 * With the lock off → directly [IdentityViewModel.revealMnemonic].
 * The VM is reused via [viewModel] — the phrase is read-only from the sealed entropy,
 * so a separate instance is safe.
 *
 * `APPLOCK-FORGOT-PIN-DISABLES-SEED-PHRASE-GATE`: a third state —
 * [AppLockVault.SecretAccess.DENIED]. The gate asked `vault.isEnabled()`, and
 * "Forgot PIN?" on the lock screen cleared exactly that flag, so one tap on the
 * neighbouring screen produced the mnemonic. The decision is taken by
 * [AppLockVault.secretAccess]; the reset marker survives lifting the lock.
 */
@Composable
fun BackupPhraseCard(
    modifier: Modifier = Modifier,
    /** TASK-674: false on the phrase's own screen, whose title already names it. */
    labelled: Boolean = true,
    vm: IdentityViewModel = viewModel(),
) {
    val mnem by vm.mnemonic.collectAsState()
    val ctx = LocalContext.current
    val vault = remember { AppLockVault.real(MinApp.from(ctx).prefs) }
    var showGate by rememberSaveable { mutableStateOf(false) }
    var showDenied by rememberSaveable { mutableStateOf(false) }
    // TASK-561: the phrase check put off in onboarding is passed here, behind
    // the same gate that shows the phrase.
    val phraseCheck = remember { PhraseCheckFlag(MinApp.from(ctx).prefs) }
    var checkPending by remember { mutableStateOf(phraseCheck.pending) }
    var wantCheck by remember { mutableStateOf(false) }

    fun openPhrase(check: Boolean) {
        wantCheck = check
        // `APPLOCK-FORGOT-PIN-DISABLES-SEED-PHRASE-GATE`: the vault decides,
        // not `isEnabled()`. The old condition was cleared by one tap on
        // "Forgot PIN?" on the lock screen — which switched off exactly this flag.
        when (vault.secretAccess()) {
            AppLockVault.SecretAccess.GATED -> showGate = true
            AppLockVault.SecretAccess.DENIED -> showDenied = true
            AppLockVault.SecretAccess.OPEN -> vm.revealMnemonic()
        }
    }

    val shown = mnem
    if (shown is MnemonicUi.Shown) {
        if (wantCheck) {
            PhraseCheckDialog(
                phrase = shown.phrase,
                onPassed = {
                    phraseCheck.pending = false
                    checkPending = false
                    wantCheck = false
                    vm.hideMnemonic()
                },
                onDismiss = {
                    wantCheck = false
                    vm.hideMnemonic()
                },
            )
        } else {
            MnemonicDialog(
                phrase = shown.phrase,
                onDismiss = { vm.hideMnemonic() },
            )
        }
    }
    PhraseCardBody(
        mnem = mnem,
        checkPending = checkPending,
        onShow = { openPhrase(check = false) },
        onCheck = { openPhrase(check = true) },
        modifier = modifier,
        labelled = labelled,
    )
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

/**
 * What [BackupPhraseCard] shows, without its state: the "Show" button, the
 * pending check, what went wrong reading the phrase, and the warning.
 */
@Composable
internal fun PhraseCardBody(
    mnem: MnemonicUi,
    checkPending: Boolean,
    onShow: () -> Unit,
    onCheck: () -> Unit,
    modifier: Modifier = Modifier,
    labelled: Boolean = true,
) {
    Column(
        modifier = modifier
            .fillMaxWidth()
            .background(MaterialTheme.colorScheme.surface)
            .padding(MinSpacing.s16),
    ) {
        if (labelled) {
            Text(
                stringResource(R.string.id_backup_phrase).uppercase(),
                color = MaterialTheme.minColors.text2,
                style = MaterialTheme.typography.labelMedium,
            )
            Spacer(Modifier.height(MinSpacing.s8))
        }
        Button(
            onClick = onShow,
            modifier = Modifier.fillMaxWidth(),
            shape = MinShapes.fieldButton,
            colors = ButtonDefaults.buttonColors(
                containerColor = MaterialTheme.minColors.surface2,
                contentColor = MaterialTheme.colorScheme.onSurface,
            ),
        ) {
            Icon(MinIcons.Eye, contentDescription = null, modifier = Modifier.height(16.dp))
            Spacer(Modifier.width(MinSpacing.s8))
            Text(stringResource(R.string.id_show), style = MaterialTheme.typography.labelLarge)
        }
        if (checkPending) {
            Spacer(Modifier.height(MinSpacing.s8))
            Text(
                stringResource(R.string.phrase_check_reminder_sub),
                color = MaterialTheme.minColors.warn,
                style = MaterialTheme.typography.bodySmall,
            )
            // TASK-675 (3): no inner padding at the start, so the action lines up with the text above.
            TextButton(onClick = onCheck, contentPadding = PaddingValues(end = MinSpacing.s12)) {
                Text(stringResource(R.string.phrase_check_reminder))
            }
        }
        if (mnem is MnemonicUi.Unavailable) {
            Spacer(Modifier.height(MinSpacing.s8))
            Text(
                stringResource(R.string.id_backup_unavailable),
                color = MaterialTheme.minColors.text2,
                style = MaterialTheme.typography.bodySmall,
            )
        }
        // TASK-518 (2): the phrase exists but could not be read now — not "unavailable".
        (mnem as? MnemonicUi.Failed)?.let { failed ->
            Spacer(Modifier.height(MinSpacing.s8))
            Text(
                stringResource(failed.reason),
                color = MaterialTheme.colorScheme.error,
                style = MaterialTheme.typography.bodySmall,
            )
        }
        Spacer(Modifier.height(MinSpacing.s12))
        Row(horizontalArrangement = Arrangement.spacedBy(MinSpacing.s12)) {
            Icon(MinIcons.Warning, contentDescription = null, tint = MaterialTheme.minColors.text2, modifier = Modifier.size(16.dp))
            Text(
                stringResource(R.string.id_backup_warn),
                color = MaterialTheme.minColors.text2,
                style = MaterialTheme.typography.bodySmall,
            )
        }
    }
}

/** The phrase's own screen with a check pending (TASK-675: the check lines up with the text). */
@MinPreviews
@Composable
private fun PhraseCardPreview() {
    MinPreviewSurface {
        SettingsGroup {
            PhraseCardBody(mnem = MnemonicUi.Hidden, checkPending = true, onShow = {}, onCheck = {}, labelled = false)
        }
    }
}

@Composable
private fun MnemonicDialog(
    phrase: String,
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
            shape = MinShapes.dialog,
            color = MaterialTheme.colorScheme.surface,
        ) {
            Column(
                modifier = Modifier.padding(MinSpacing.s20),
                horizontalAlignment = Alignment.CenterHorizontally,
            ) {
                Text(
                    stringResource(R.string.id_backup_phrase),
                    color = MaterialTheme.colorScheme.onSurface,
                    style = MaterialTheme.typography.titleLarge,
                )
                Spacer(Modifier.height(MinSpacing.s16))
                Row(horizontalArrangement = Arrangement.spacedBy(MinSpacing.s16)) {
                    listOf(words.take(half), words.drop(half)).forEachIndexed { col, group ->
                        Column {
                            group.forEachIndexed { i, w ->
                                Text(
                                    text = "${col * half + i + 1}. $w",
                                    color = MaterialTheme.colorScheme.onSurface,
                                    // SEC-17 UI: a 24-word phrase is smaller, so that it fits.
                                    // TASK-719 (design audit №50): tabular figures, not monospace.
                                    style = (if (words.size > 12) MaterialTheme.typography.bodyMedium
                                            else MaterialTheme.typography.bodyLarge).copy(fontFeatureSettings = TabularFigures),
                                    modifier = Modifier.padding(vertical = MinSpacing.s4),
                                )
                            }
                        }
                    }
                }
                Spacer(Modifier.height(MinSpacing.s12))
                Text(
                    stringResource(R.string.id_backup_warn),
                    color = MaterialTheme.minColors.text2,
                    style = MaterialTheme.typography.bodySmall,
                    textAlign = TextAlign.Center,
                )
                Spacer(Modifier.height(MinSpacing.s12))
                Row(horizontalArrangement = Arrangement.spacedBy(MinSpacing.s8)) {
                    SecretCopyButton(secret = phrase)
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
 * U6 FT-3 (SECURITY P1): the gate before showing the backup phrase when app lock
 * is enabled. It reuses the `LockGateScreen` approach (suspend [AppLockVault.verify]
 * with the built-in throttle + an optional [BiometricPrompt]), but WITHOUT a
 * "Forgot PIN?"/disable escape: the only ways out are a successful
 * `verify()` OR successful biometrics. Cancel simply closes the dialog
 * (the phrase is not shown). [verify] is suspend; the button is locked
 * while in flight (no parallel attempts).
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
    var tooShort by remember { mutableStateOf(false) }
    var inFlight by remember { mutableStateOf(false) }
    val scope = rememberCoroutineScope()

    val bioTitle = stringResource(R.string.id_gate_title)
    val bioCancel = stringResource(R.string.close)
    val bioOk = remember {
        vault.isBiometricEnabled() &&
            BiometricManager.from(ctx).canAuthenticate(
                GATE_BIOMETRICS,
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
                .setAllowedAuthenticators(GATE_BIOMETRICS)
                .build(),
        )
    }
    LaunchedEffect(Unit) { if (bioOk) promptBiometric() }

    MinDialog(
        onDismissRequest = onDismiss,
        // TASK-719 (design audit №15): a PIN is typed here; kept off screen recordings.
        secure = true,
        title = { Text(stringResource(R.string.id_gate_title)) },
        text = {
            Column {
                Text(
                    stringResource(R.string.id_gate_sub),
                    color = MaterialTheme.minColors.text2,
                    style = MaterialTheme.typography.bodyMedium,
                )
                Spacer(Modifier.height(MinSpacing.s12))
                OutlinedTextField(
                    value = pin,
                    onValueChange = { s ->
                        pin = s.filter { it.isDigit() }.take(12)
                        wrong = false
                        tooShort = false
                    },
                    label = { Text(stringResource(R.string.applock_enter_pin)) },
                    singleLine = true,
                    visualTransformation = PasswordVisualTransformation(),
                    keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.NumberPassword),
                    modifier = Modifier.fillMaxWidth(),
                )
                // TASK-558: a PIN too short to be one is said, not ignored.
                val notice = when {
                    wrong -> R.string.applock_wrong_pin
                    tooShort -> R.string.applock_pin_policy
                    else -> null
                }
                if (notice != null) {
                    Text(
                        stringResource(notice),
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
                enabled = !inFlight,
                onClick = {
                    if (inFlight) return@DialogPrimaryButton
                    if (!AppLockCrypto.isValidPin(pin)) {
                        tooShort = true
                        return@DialogPrimaryButton
                    }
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
            ) {
                // TASK-558: the check (and its throttle pause) shows as work.
                // TASK-719 (design audit №39): it confirms who you are, it unlocks nothing.
                Text(stringResource(if (inFlight) R.string.applock_checking else R.string.action_confirm))
            }
        },
        dismissButton = {
            DialogGhostButton(onClick = onDismiss) {
                Text(stringResource(R.string.cancel))
            }
        },
    )
}
