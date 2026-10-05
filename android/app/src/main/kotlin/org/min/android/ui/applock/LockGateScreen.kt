// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.applock

import androidx.compose.foundation.background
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
import org.min.android.AppLockCrypto
import org.min.android.AppLockVault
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
 * MSGR-APPLOCK A3 — экран-замок. Перекрывает весь UI пока PIN не
 * введён (gate решает MainActivity по [AppLockVault.isEnabled]).
 *
 * Throttle (security↔UX, BUG-NEW-5): после неверного ввода —
 * экспоненциальная пауза [AppLockCrypto.throttleDelayMs]. Счётчик
 * `failedAttempts` persistent в [SharedPreferences] (переживает
 * рестарт процесса и `am force-stop` — закрытие ADB-loop bypass).
 * Сам sleep делается ВНУТРИ [AppLockVault.verify] (suspend),
 * поэтому UI не может обойти throttle simple-restart'ом.
 *
 * Биометрия = optional поверх PIN (auto-prompt + fallback-кнопка).
 *
 * «Забыли PIN?» — честно: recovery-flow НЕТ (PIN не восстановим, он
 * лишь deterrent). Сброс = [AppLockVault.forgotPinReset] (замок снят);
 * сами сообщения целы (их at-rest защищает SEC-1, не app-lock). Именно
 * `forgotPinReset`, а не `disable`: сброс без доказанного владения
 * закрывает показ backup-фразы (`AppLockVault.SecretAccess.DENIED`).
 */
@Composable
fun LockGateScreen(
    vault: AppLockVault,
    onUnlocked: () -> Unit,
) {
    var pin by remember { mutableStateOf("") }
    var failed by remember { mutableIntStateOf(vault.failedAttempts()) }
    var lockRemaining by remember { mutableIntStateOf(0) } // сек до разблокировки ввода
    var error by remember { mutableStateOf(false) }
    var showForgot by remember { mutableStateOf(false) }
    var inFlight by remember { mutableStateOf(false) }
    val scope = rememberCoroutineScope()

    // Throttle-таймер: тикаем lockRemaining → 0 (ввод заблокирован пока >0).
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
        // Throttle живёт ВНУТРИ vault.verify (suspend) — закрывает
        // ADB-loop bypass. UI лишь отражает оставшееся время.
        val delaySec = (AppLockCrypto.throttleDelayMs(failed) / 1000).toInt()
        if (delaySec > 0) lockRemaining = delaySec
        scope.launch {
            try {
                val ok = vault.verify(pin)
                if (ok) {
                    onUnlocked()
                } else {
                    failed = vault.failedAttempts()
                    error = true
                    pin = ""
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
        // Cold-path: на стандартном Compose-in-Activity ctx = host
        // Activity (FragmentActivity после A4-свитча). Если обёртка
        // Compose-контекста вернёт null — НЕ молчим: лог + PIN-fallback
        // (кнопка/кейпад остаются). Сам путь не проверен on-device
        // (нет enrolled-отпечатка на эмуляторе) — honest-boundary.
        val activity = ctx as? FragmentActivity ?: run {
            Timber.w("APPLOCK: biometric ctx is not FragmentActivity — PIN fallback")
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
    // Авто-prompt один раз при входе на экран (Telegram-like); если
    // юзер отменил — остаётся PIN + кнопка ниже как fallback.
    LaunchedEffect(Unit) { if (bioOk) promptBiometric() }

    // TASK-190: MainActivity is not locked to portrait; in landscape the gate is
    // taller than the screen. The scroll keeps fillMaxSize's minimum height, so
    // a gate that fits stays centred.
    Column(
        modifier = Modifier
            .fillMaxSize()
            .background(MaterialTheme.colorScheme.background)
            .verticalScroll(rememberScrollState())
            .padding(horizontal = 32.dp),
        horizontalAlignment = Alignment.CenterHorizontally,
        verticalArrangement = Arrangement.Center,
    ) {
        Icon(
            MinIcons.Shield,
            contentDescription = null,
            tint = MaterialTheme.colorScheme.primary,
            modifier = Modifier.size(48.dp),
        )
        Spacer(Modifier.height(16.dp))
        Text(
            stringResource(R.string.applock_enter_pin),
            color = MaterialTheme.colorScheme.onBackground,
            style = MaterialTheme.typography.titleLarge,
        )
        Spacer(Modifier.height(24.dp))

        // Индикатор-точки (растут по мере ввода; max 12).
        val dotsLabel = stringResource(R.string.applock_digits_entered, pin.length)
        Row(
            horizontalArrangement = Arrangement.spacedBy(12.dp),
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

        Spacer(Modifier.height(16.dp))
        val status = when {
            locked -> stringResource(R.string.applock_locked_for, lockRemaining)
            error -> stringResource(R.string.applock_wrong_pin)
            else -> " "
        }
        Text(
            status,
            color = if (locked || error) MaterialTheme.minColors.warn
            else MaterialTheme.colorScheme.onBackground,
            style = MaterialTheme.typography.bodyMedium,
            // TASK-190: "wrong PIN" and "locked for …" are announced.
            modifier = Modifier.semantics { liveRegion = LiveRegionMode.Polite },
        )

        Spacer(Modifier.height(24.dp))

        // Цифровая клавиатура: 1-9, [⌫ 0 ✓].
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
                            when (key) {
                                "del" -> if (pin.isNotEmpty()) pin = pin.dropLast(1)
                                "ok" -> if (AppLockCrypto.isValidPin(pin)) submit()
                                else -> if (pin.length < maxLen) pin += key
                            }
                        },
                    )
                }
            }
            Spacer(Modifier.height(12.dp))
        }

        Spacer(Modifier.height(8.dp))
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
                    // `APPLOCK-FORGOT-PIN-DISABLES-SEED-PHRASE-GATE`: НЕ `disable()`.
                    // Оба снимают замок, но `forgotPinReset` оставляет метку «владение
                    // не доказано», и гейт backup-фразы её читает. С `disable()` этот
                    // тап выдавал BIP39-мнемонику на соседнем экране.
                    vault.forgotPinReset()
                    onUnlocked()
                }) {
                    Text(
                        stringResource(R.string.applock_forgot_confirm),
                    )
                }
            },
            dismissButton = {
                DialogGhostButton(onClick = { showForgot = false }) {
                    Text(stringResource(android.R.string.cancel))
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
            .padding(6.dp)
            .size(64.dp)
            .clip(CircleShape)
            .background(
                if (isAction) Color.Transparent else MaterialTheme.minColors.surface2,
            )
            .clickable(enabled = enabled, role = Role.Button, onClick = onClick),
        contentAlignment = Alignment.Center,
    ) {
        when (label) {
            "del" -> Icon(
                MinIcons.Back,
                contentDescription = stringResource(R.string.applock_delete),
                tint = if (enabled) MaterialTheme.colorScheme.onBackground
                else MaterialTheme.minColors.text3,
            )
            "ok" -> Icon(
                MinIcons.Send,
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
