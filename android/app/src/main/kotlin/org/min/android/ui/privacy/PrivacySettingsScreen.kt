package org.min.android.ui.privacy

import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Switch
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import org.min.android.MainActivity
import org.min.android.MinApp
import org.min.android.R
import org.min.android.ui.components.MinIcons
import org.min.android.ui.components.MinRow
import org.min.android.ui.components.ScreenHeader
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
    Column(
        modifier = Modifier
            .fillMaxSize()
            .background(MaterialTheme.colorScheme.background),
    ) {
        ScreenHeader(title = stringResource(R.string.privacy_title), onBack = onBack)
        Column(modifier = Modifier.background(MaterialTheme.colorScheme.surface)) {
            NavRow(MinIcons.Shield, R.string.s_applock, R.string.s_applock_sub, onOpenAppLock)
            NavRow(MinIcons.Shield, R.string.s_blocked, R.string.s_blocked_sub, onOpenBlocked)
            ToggleRow(
                MinIcons.Shield,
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
                R.string.s_bg_delivery,
                R.string.s_bg_delivery_sub,
                bgDelivery,
            ) { on ->
                // FT-net4 bug-2/7: persist + сразу протолкнуть в живой узел.
                MinApp.from(ctx).backgroundDelivery = on
                MinApp.from(ctx).setBackgroundDeliveryAsync(on)
                bgDelivery = on
            }
        }
    }
}

/** Строка-переход (тот же стиль, что в [SettingsScreen]). */
@Composable
private fun NavRow(icon: androidx.compose.ui.graphics.vector.ImageVector, title: Int, sub: Int, onClick: () -> Unit) {
    MinRow(
        title = stringResource(title),
        subtitle = stringResource(sub),
        onClick = onClick,
        left = { RowIcon(icon) },
        right = { Icon(MinIcons.Chevron, null, tint = MaterialTheme.minColors.text3) },
    )
}

/** Toggle-строка с тем же left-icon-боксом. */
@Composable
private fun ToggleRow(
    icon: androidx.compose.ui.graphics.vector.ImageVector,
    title: Int,
    sub: Int,
    checked: Boolean,
    onChange: (Boolean) -> Unit,
) {
    MinRow(
        title = stringResource(title),
        subtitle = stringResource(sub),
        onClick = { onChange(!checked) },
        left = { RowIcon(icon) },
        right = { Switch(checked = checked, onCheckedChange = onChange) },
    )
}

@Composable
private fun RowIcon(icon: androidx.compose.ui.graphics.vector.ImageVector) {
    Box(
        modifier = Modifier
            .size(32.dp)
            .clip(RoundedCornerShape(8.dp))
            .background(MaterialTheme.minColors.surface2),
        contentAlignment = Alignment.Center,
    ) {
        Icon(icon, null, tint = MaterialTheme.colorScheme.primary, modifier = Modifier.size(18.dp))
    }
}
