// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.applock

import androidx.compose.foundation.background
import org.min.android.ui.theme.MinSpacing
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.shape.CircleShape
import androidx.biometric.BiometricManager
import androidx.biometric.BiometricPrompt
import androidx.compose.foundation.clickable
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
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
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.semantics.LiveRegionMode
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.clearAndSetSemantics
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.liveRegion
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.unit.dp
import androidx.core.content.ContextCompat
import androidx.fragment.app.FragmentActivity
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import org.min.android.ui.components.DialogGhostButton
import org.min.android.ui.components.DialogPrimaryButton
import org.min.android.ui.components.MinDialog
import timber.log.Timber
import org.min.android.security.AppLockCrypto
import org.min.android.security.AppLockVault
import org.min.android.security.PrefsWriteFailed
import org.min.android.R
import org.min.android.ui.components.MinIcons
import org.min.android.ui.theme.minColors

/**
 * Which biometrics open a gate (the app lock and the recovery-phrase gate).
 * TASK-213: Class 3 only. Class 2 includes face unlock that a photo can
 * fool, and the availability check and the prompt must agree, hence one
 * constant for both.
 */
internal const val GATE_BIOMETRICS: Int = BiometricManager.Authenticators.BIOMETRIC_STRONG

/**
 * MSGR-APPLOCK A3 — the lock screen. It covers the whole UI until the PIN is
 * entered (the gate is decided by MainActivity via [AppLockVault.isEnabled]).
 *
 * Throttle (security↔UX, BUG-NEW-5): after a wrong entry —
 * an exponential pause [AppLockCrypto.throttleDelayMs]. The counter
 * `failedAttempts` is persistent in [SharedPreferences] (it survives a
 * process restart and `am force-stop` — this closes the ADB-loop bypass).
 * The sleep itself happens INSIDE [AppLockVault.verify] (suspend),
 * so the UI cannot bypass the throttle with a simple restart.
 * TASK-571: the pause runs right after the miss, input locked, and the next
 * PIN is checked without waiting again — the vault sleeps only what is left.
 * Before, the pause showed on the NEXT "ok", and a right PIN read as refused.
 *
 * Biometrics = optional on top of the PIN (auto-prompt + fallback button).
 *
 * "Forgot PIN?" — honestly: there is NO recovery flow (the PIN cannot be recovered, it is
 * only a deterrent). The reset = [AppLockVault.forgotPinReset] (the lock is removed);
 * the messages themselves are intact (they are protected at rest by SEC-1, not by the app lock).
 * Precisely
 * `forgotPinReset`, not `disable`: a reset without proven ownership
 * closes the display of the backup phrase (`AppLockVault.SecretAccess.DENIED`).
 */
@Composable
fun LockGateScreen(
    vault: AppLockVault,
    onUnlocked: () -> Unit,
) {
    var pin by remember { mutableStateOf("") }
    // Seconds until input unlocks: what is left of the pause, from the start too.
    var lockRemaining by remember { mutableIntStateOf(pauseSeconds(vault)) }
    var error by remember { mutableStateOf(false) }
    // TASK-558: "ok" on a PIN too short to be one says so instead of nothing.
    var tooShort by remember { mutableStateOf(false) }
    var writeFailed by remember { mutableStateOf(false) }
    var showForgot by remember { mutableStateOf(false) }
    var inFlight by remember { mutableStateOf(false) }
    val scope = rememberCoroutineScope()

    // Throttle timer: ticks lockRemaining → 0 (input is blocked while >0).
    LaunchedEffect(lockRemaining) {
        if (lockRemaining > 0) {
            delay(1000)
            lockRemaining -= 1
        }
    }

    val locked = lockRemaining > 0 || inFlight
    val maxLen = 12

    fun submit() {
        if (inFlight) return
        inFlight = true
        // The throttle lives INSIDE vault.verify (suspend) — it closes the
        // ADB-loop bypass. The UI only reflects the remaining time.
        scope.launch {
            try {
                writeFailed = false
                // TASK-538: a failed-attempts count the disk refused opens
                // nothing — the PIN was not checked (fail closed).
                val ok = try {
                    vault.verify(pin)
                } catch (e: PrefsWriteFailed) {
                    Timber.w(e, "app lock: attempt refused, the counter was not written")
                    writeFailed = true
                    pin = ""
                    return@launch
                }
                if (ok) {
                    onUnlocked()
                } else {
                    error = true
                    pin = ""
                    lockRemaining = pauseSeconds(vault)
                }
            } finally {
                inFlight = false
            }
        }
    }

    val ctx = LocalContext.current
    val bioTitle = stringResource(R.string.applock_biometric_title)
    val bioCancel = stringResource(R.string.applock_biometric_cancel)
    val bioOk = remember {
        vault.isBiometricEnabled() &&
            BiometricManager.from(ctx).canAuthenticate(
                GATE_BIOMETRICS,
            ) == BiometricManager.BIOMETRIC_SUCCESS
    }
    fun promptBiometric() {
        // Cold path: on a standard Compose-in-Activity the ctx is the host
        // Activity (FragmentActivity after the A4 switch). If the wrapper
        // of the Compose context returns null — we do NOT stay silent: log + PIN fallback
        // (the button/keypad remain). The path itself is not verified on the device
        // (there is no enrolled fingerprint on the emulator) — an honest boundary.
        val activity = ctx as? FragmentActivity ?: run {
            Timber.w("app lock: biometric ctx is not FragmentActivity — PIN fallback")
            return
        }
        val prompt = BiometricPrompt(
            activity,
            ContextCompat.getMainExecutor(ctx),
            object : BiometricPrompt.AuthenticationCallback() {
                override fun onAuthenticationSucceeded(
                    result: BiometricPrompt.AuthenticationResult,
                ) = onUnlocked()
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
    // Auto-prompt once on entering the screen (Telegram-like); if
    // the user cancels — the PIN + the button below remain as a fallback.
    LaunchedEffect(Unit) { if (bioOk) promptBiometric() }

    // TASK-190: MainActivity is not locked to portrait; in landscape the gate is
    // taller than the screen. The scroll keeps fillMaxSize's minimum height, so
    // a gate that fits stays centred.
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
            stringResource(R.string.applock_enter_pin),
            color = MaterialTheme.colorScheme.onBackground,
            style = MaterialTheme.typography.titleLarge,
        )
        Spacer(Modifier.height(MinSpacing.s24))

        // Indicator dots (they grow as input is entered; max 12).
        val dotsLabel = stringResource(R.string.applock_digits_entered, pin.length)
        Row(
            horizontalArrangement = Arrangement.spacedBy(MinSpacing.s12),
            modifier = Modifier.clearAndSetSemantics { contentDescription = dotsLabel },
        ) {
            val shown = pin.length.coerceAtMost(maxLen)
            repeat(shown.coerceAtLeast(4).coerceAtMost(maxLen)) { i ->
                val filled = i < pin.length
                Box(
                    modifier = Modifier
                        .size(14.dp)
                        .clip(CircleShape)
                        .background(
                            if (filled) MaterialTheme.colorScheme.primary
                            else MaterialTheme.minColors.surface2,
                        ),
                )
            }
        }

        Spacer(Modifier.height(MinSpacing.s16))
        // TASK-550: a check in flight with no pause left is not a wait of
        // "0 s"; it says it is checking, in the quiet colour, not a warning.
        val status = when {
            lockRemaining > 0 -> stringResource(R.string.applock_locked_for, lockRemaining)
            inFlight -> stringResource(R.string.applock_checking)
            writeFailed -> stringResource(R.string.applock_write_failed)
            error -> stringResource(R.string.applock_wrong_pin)
            tooShort -> stringResource(R.string.applock_pin_policy)
            else -> " "
        }
        Text(
            status,
            color = when {
                // TASK-719 (design audit #17): a refusal in the error colour, as every field error.
                lockRemaining > 0 || error || writeFailed || tooShort -> MaterialTheme.colorScheme.error
                inFlight -> MaterialTheme.minColors.text2
                else -> MaterialTheme.colorScheme.onBackground
            },
            style = MaterialTheme.typography.bodyMedium,
            // TASK-190: "wrong PIN" and "locked for …" are announced.
            modifier = Modifier.semantics { liveRegion = LiveRegionMode.Polite },
        )

        Spacer(Modifier.height(MinSpacing.s24))

        // Digital keypad: 1-9, [⌫ 0 ✓].
        val rows = listOf(
            listOf("1", "2", "3"),
            listOf("4", "5", "6"),
            listOf("7", "8", "9"),
            listOf("del", "0", "ok"),
        )
        rows.forEach { row ->
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceEvenly,
            ) {
                row.forEach { key ->
                    KeypadKey(
                        label = key,
                        enabled = !locked,
                        onClick = {
                            error = false
                            tooShort = false
                            when (key) {
                                "del" -> if (pin.isNotEmpty()) pin = pin.dropLast(1)
                                "ok" -> if (AppLockCrypto.isValidPin(pin)) submit() else tooShort = true
                                else -> if (pin.length < maxLen) pin += key
                            }
                        },
                    )
                }
            }
            Spacer(Modifier.height(MinSpacing.s12))
        }

        Spacer(Modifier.height(MinSpacing.s8))
        if (bioOk && !locked) {
            TextButton(onClick = { promptBiometric() }) {
                Text(
                    stringResource(R.string.applock_biometric_use),
                    color = MaterialTheme.colorScheme.primary,
                )
            }
        }
        TextButton(onClick = { showForgot = true }) {
            Text(
                stringResource(R.string.applock_forgot),
                // TASK-190: a way out, not a failure; error red is kept for wrong PINs.
                color = MaterialTheme.minColors.text2,
            )
        }
    }

    if (showForgot) {
        MinDialog(
            onDismissRequest = { showForgot = false },
            title = { Text(stringResource(R.string.applock_forgot)) },
            text = { Text(stringResource(R.string.applock_forgot_body)) },
            confirmButton = {
                DialogPrimaryButton(stop = true, onClick = {
                    showForgot = false
                    // `APPLOCK-FORGOT-PIN-DISABLES-SEED-PHRASE-GATE`: NOT `disable()`.
                    // Both remove the lock, but `forgotPinReset` leaves the mark "ownership
                    // not proven", and the backup-phrase gate reads it. With `disable()` this
                    // tap gave the BIP39 mnemonic on the neighbouring screen.
                    // TASK-538: a reset the disk refused does not let the person in.
                    val reset = try {
                        vault.forgotPinReset()
                        true
                    } catch (e: PrefsWriteFailed) {
                        Timber.w(e, "app lock: PIN reset refused by the disk")
                        writeFailed = true
                        false
                    }
                    if (reset) onUnlocked()
                }) {
                    Text(
                        stringResource(R.string.applock_forgot_confirm),
                    )
                }
            },
            dismissButton = {
                DialogGhostButton(onClick = { showForgot = false }) {
                    Text(stringResource(R.string.cancel))
                }
            },
        )
    }
}

@Composable
private fun KeypadKey(label: String, enabled: Boolean, onClick: () -> Unit) {
    val isAction = label == "del" || label == "ok"
    Box(
        modifier = Modifier
            .padding(MinSpacing.s8)
            .size(64.dp)
            .clip(CircleShape)
            .background(
                if (isAction) Color.Transparent else MaterialTheme.minColors.surface2,
            )
            .clickable(enabled = enabled, role = Role.Button, onClick = onClick),
        contentAlignment = Alignment.Center,
    ) {
        when (label) {
            // TASK-719 (design audit #33): erase is a backspace key, confirm a
            // check — not "Back" and the paper plane of Send.
            "del" -> Icon(
                MinIcons.Backspace,
                contentDescription = stringResource(R.string.applock_delete),
                tint = if (enabled) MaterialTheme.colorScheme.onBackground
                else MaterialTheme.minColors.text3,
            )
            "ok" -> Icon(
                MinIcons.Check1,
                contentDescription = stringResource(R.string.applock_unlock),
                tint = if (enabled) MaterialTheme.colorScheme.primary
                else MaterialTheme.minColors.text3,
            )
            else -> Text(
                label,
                color = if (enabled) MaterialTheme.colorScheme.onBackground
                else MaterialTheme.minColors.text3,
                style = MaterialTheme.typography.headlineSmall,
                fontWeight = FontWeight.Medium,
            )
        }
    }
}

/** TASK-571: what is left of [vault]'s pause, in whole seconds rounded up. */
private fun pauseSeconds(vault: AppLockVault): Int =
    ((vault.pauseRemainingMs() + 999) / 1000).toInt()
