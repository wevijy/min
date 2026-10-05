// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.privacy

import androidx.compose.foundation.background
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.size
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import org.min.android.MainActivity
import org.min.android.MinApp
import org.min.android.R
import org.min.android.ui.components.MinIcons
import org.min.android.ui.components.MinRow
import org.min.android.ui.components.ScreenHeader
import org.min.android.ui.components.Toggle
import org.min.android.ui.components.switchRow
import org.min.android.ui.theme.MinDimens
import org.min.android.ui.theme.MinShapes
import org.min.android.ui.theme.minColors

/**
 * U6 FT-9: хаб «Приватность». Собирает три прежде разрозненных пункта
 * настроек: блокировку приложения и список заблокированных контактов
 * (навигация в существующие экраны) плюс тоггл защиты экрана (перенесён
 * как есть из [SettingsScreen]). [LocalContext] здесь — та же
 * `MainActivity`, поэтому `applyScreenSecurity()` резолвится.
 */
@Composable
fun PrivacySettingsScreen(
    onBack: () -> Unit,
    onOpenAppLock: () -> Unit,
    onOpenBlocked: () -> Unit,
) {
    val ctx = LocalContext.current
    // SCRSEC-2: A (попросить собеседников, default ON) + B (скрыть свой
    // экран, default OFF) — независимые тогглы.
    var askNoss by remember { mutableStateOf(MinApp.from(ctx).askNoScreenshot) }
    var selfScr by remember { mutableStateOf(MinApp.from(ctx).selfScreenSecurity) }
    // FT-net4 bug-2/7: «Доставка в фоне» (default ON).
    var bgDelivery by remember { mutableStateOf(MinApp.from(ctx).backgroundDelivery) }
    // MSGR-DELIVERY: «Досылка в фоне» (исходящие) + «Отметки о прочтении».
    var bgResend by remember { mutableStateOf(MinApp.from(ctx).backgroundResend) }
    var readReceipts by remember { mutableStateOf(MinApp.from(ctx).sendReadReceipts) }
    // MSGR-TYPING: «неписалка» (единица 14) — соседняя строка к нечиталке.
    var typingMarkers by remember { mutableStateOf(MinApp.from(ctx).sendTypingMarkers) }
    // FWD-POLICY (единица 15): «не выносить мои сообщения из чата» (default OFF).
    var askNoFwd by remember { mutableStateOf(MinApp.from(ctx).askNoForward) }
    Column(
        modifier = Modifier
            .fillMaxSize()
            .background(MaterialTheme.colorScheme.background),
    ) {
        ScreenHeader(title = stringResource(R.string.privacy_title), onBack = onBack)
        // TASK-190: nine rows with subtitles outgrow a landscape phone.
        Column(
            modifier = Modifier
                .verticalScroll(rememberScrollState())
                .background(MaterialTheme.colorScheme.surface),
        ) {
            NavRow(MinIcons.Lock, MaterialTheme.colorScheme.primary, R.string.s_applock, R.string.s_applock_sub, onOpenAppLock)
            // TASK-190: error red only for failures; the prototype gives this row the muted tone.
            NavRow(MinIcons.Shield, MaterialTheme.minColors.text2, R.string.s_blocked, R.string.s_blocked_sub, onOpenBlocked)
            ToggleRow(
                MinIcons.Shield,
                MaterialTheme.minColors.accent,
                R.string.s_ask_noss,
                R.string.s_ask_noss_sub,
                askNoss,
            ) { on ->
                // A: только persist; политика уедет пиру при следующем
                // открытии чата (ChatScreen → onChatOpened → sendScreenPolicy).
                MinApp.from(ctx).askNoScreenshot = on
                askNoss = on
            }
            ToggleRow(
                MinIcons.Eye,
                MaterialTheme.minColors.ok,
                R.string.s_scrsec,
                R.string.s_scrsec_sub,
                selfScr,
            ) { on ->
                // B: локальный FLAG_SECURE — применяем сразу (база окна).
                MinApp.from(ctx).selfScreenSecurity = on
                (ctx as? MainActivity)?.setScreenSecure(false)
                selfScr = on
            }
            ToggleRow(
                MinIcons.Shield,
                MaterialTheme.colorScheme.primary,
                R.string.s_bg_delivery,
                R.string.s_bg_delivery_sub,
                bgDelivery,
            ) { on ->
                // FT-net4 bug-2/7: persist + сразу протолкнуть в живой узел.
                MinApp.from(ctx).backgroundDelivery = on
                MinApp.from(ctx).setBackgroundDeliveryAsync(on)
                bgDelivery = on
            }
            ToggleRow(
                MinIcons.Send,
                MaterialTheme.colorScheme.primary,
                R.string.s_bg_resend,
                R.string.s_bg_resend_sub,
                bgResend,
            ) { on ->
                // MSGR-DELIVERY: зеркало «Доставки в фоне» для исходящих.
                MinApp.from(ctx).backgroundResend = on
                MinApp.from(ctx).setBackgroundResendAsync(on)
                bgResend = on
            }
            ToggleRow(
                MinIcons.Check2,
                MaterialTheme.minColors.accent,
                R.string.s_read_receipts,
                R.string.s_read_receipts_sub,
                readReceipts,
            ) { on ->
                // MSGR-DELIVERY: гейт стоит на отправке (NodeViewModel), живой
                // узел уведомлять не нужно — команду мы просто не пошлём.
                MinApp.from(ctx).sendReadReceipts = on
                readReceipts = on
            }
            ToggleRow(
                MinIcons.Chat,
                MaterialTheme.minColors.accent,
                R.string.s_typing,
                R.string.s_typing_sub,
                typingMarkers,
            ) { on ->
                // MSGR-TYPING: гейт отправки стоит в NodeViewModel, показ
                // чужого индикатора — в ChatScreen; узел уведомлять не о чем,
                // команду мы просто не пошлём.
                MinApp.from(ctx).sendTypingMarkers = on
                typingMarkers = on
            }
            ToggleRow(
                MinIcons.Bookmark,
                MaterialTheme.minColors.accent,
                R.string.s_ask_nofwd,
                R.string.s_ask_nofwd_sub,
                askNoFwd,
            ) { on ->
                // Только persist: политика уедет пиру при следующем открытии
                // чата тем же пакетом, что просьба про скриншоты (mirror A).
                MinApp.from(ctx).askNoForward = on
                askNoFwd = on
            }
        }
    }
}

/** Строка-переход (тот же стиль, что в [SettingsScreen]). */
@Composable
private fun NavRow(icon: androidx.compose.ui.graphics.vector.ImageVector, tint: Color, title: Int, sub: Int, onClick: () -> Unit) {
    MinRow(
        title = stringResource(title),
        subtitle = stringResource(sub),
        onClick = onClick,
        left = { RowIcon(icon, tint) },
        right = { Icon(MinIcons.Chevron, null, tint = MaterialTheme.minColors.text3) },
    )
}

/** Toggle-строка с тем же left-icon-боксом. */
@Composable
private fun ToggleRow(
    icon: androidx.compose.ui.graphics.vector.ImageVector,
    tint: Color,
    title: Int,
    sub: Int,
    checked: Boolean,
    onChange: (Boolean) -> Unit,
) {
    MinRow(
        title = stringResource(title),
        modifier = Modifier.switchRow(on = checked, onChange = onChange),
        subtitle = stringResource(sub),
        left = { RowIcon(icon, tint) },
        right = { Toggle(on = checked) },
    )
}

@Composable
private fun RowIcon(icon: androidx.compose.ui.graphics.vector.ImageVector, tint: Color) {
    Box(
        modifier = Modifier
            .size(MinDimens.rowTile)
            .clip(MinShapes.rowTile)
            .background(tint.copy(alpha = 0.15f)),
        contentAlignment = Alignment.Center,
    ) {
        Icon(icon, null, tint = tint, modifier = Modifier.size(20.dp))
    }
}
