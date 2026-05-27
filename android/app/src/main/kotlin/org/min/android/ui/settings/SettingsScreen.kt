package org.min.android.ui.settings

import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.unit.dp
import androidx.compose.ui.res.stringResource
import org.min.android.MainActivity
import org.min.android.MinApp
import org.min.android.R
import org.min.android.ui.components.Avatar
import org.min.android.ui.components.BottomTabBar
import org.min.android.ui.components.MinIcons
import org.min.android.ui.components.MinRow
import org.min.android.ui.theme.minColors

@Composable
fun SettingsScreen(
    current: String,
    onTab: (String) -> Unit,
    onOpenIdentity: () -> Unit,
    onOpenNet: () -> Unit,
    onOpenAppLock: () -> Unit,
    onOpenRecovery: () -> Unit,
    onOpenBackup: () -> Unit,
    onOpenRosters: () -> Unit,
    onOpenGroups: () -> Unit,
    onOpenBlocked: () -> Unit,
) {
    val ctx = LocalContext.current
    val name = MinApp.from(ctx).activeIdentity ?: "—"
    var scrSec by remember { mutableStateOf(MinApp.from(ctx).screenSecurity) }
    Column(
        modifier = Modifier
            .fillMaxSize()
            .background(MaterialTheme.colorScheme.background),
    ) {
        Text(
            stringResource(R.string.settings_title),
            color = MaterialTheme.colorScheme.onBackground,
            style = MaterialTheme.typography.displaySmall,
            modifier = Modifier.padding(start = 16.dp, end = 16.dp, top = 8.dp, bottom = 18.dp),
        )
        Column(modifier = Modifier.weight(1f)) {
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .background(MaterialTheme.colorScheme.surface)
                    .clickable(onClick = onOpenIdentity)
                    .padding(16.dp),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(14.dp),
            ) {
                Avatar(name = name, size = 56.dp)
                Text(
                    name,
                    color = MaterialTheme.colorScheme.onSurface,
                    style = MaterialTheme.typography.titleLarge,
                    modifier = Modifier.weight(1f),
                )
                Icon(MinIcons.Chevron, null, tint = MaterialTheme.minColors.text3)
            }
            Column(modifier = Modifier.padding(top = 12.dp).background(MaterialTheme.colorScheme.surface)) {
                SettingsRow(MinIcons.User, R.string.s_account, R.string.s_account_sub, onOpenIdentity)
                SettingsRow(MinIcons.Sliders, R.string.s_net, R.string.s_net_sub, onOpenNet)
                SettingsRow(MinIcons.Shield, R.string.s_applock, R.string.s_applock_sub, onOpenAppLock)
                SettingsRow(MinIcons.User, R.string.s_recovery, R.string.s_recovery_sub, onOpenRecovery)
                SettingsRow(MinIcons.Copy, R.string.s_backup, R.string.s_backup_sub, onOpenBackup)
                SettingsRow(MinIcons.User, R.string.s_rosters, R.string.s_rosters_sub, onOpenRosters)
                SettingsRow(MinIcons.User, R.string.s_groups, R.string.s_groups_sub, onOpenGroups)
                SettingsRow(MinIcons.Shield, R.string.s_blocked, R.string.s_blocked_sub, onOpenBlocked)
                SettingsToggleRow(
                    MinIcons.Eye,
                    R.string.s_scrsec,
                    R.string.s_scrsec_sub,
                    scrSec,
                ) { on ->
                    MinApp.from(ctx).screenSecurity = on
                    (ctx as? MainActivity)?.applyScreenSecurity()
                    scrSec = on
                }
                SettingsRow(MinIcons.Info, R.string.s_about, R.string.s_about_sub) { /* 4c+: About */ }
            }
        }
        BottomTabBar(current = current, onTab = onTab)
    }
}

/** Toggle-вариант [SettingsRow]: тот же left-icon стиль, Switch справа. */
@Composable
private fun SettingsToggleRow(
    icon: ImageVector,
    title: Int,
    sub: Int,
    checked: Boolean,
    onChange: (Boolean) -> Unit,
) {
    MinRow(
        title = stringResource(title),
        subtitle = stringResource(sub),
        onClick = { onChange(!checked) },
        left = {
            Box(
                modifier = Modifier
                    .size(32.dp)
                    .clip(RoundedCornerShape(8.dp))
                    .background(MaterialTheme.minColors.surface2),
                contentAlignment = Alignment.Center,
            ) {
                Icon(icon, null, tint = MaterialTheme.colorScheme.primary, modifier = Modifier.size(18.dp))
            }
        },
        right = { Switch(checked = checked, onCheckedChange = onChange) },
    )
}

@Composable
private fun SettingsRow(icon: ImageVector, title: Int, sub: Int, onClick: () -> Unit) {
    MinRow(
        title = stringResource(title),
        subtitle = stringResource(sub),
        onClick = onClick,
        left = {
            Box(
                modifier = Modifier
                    .size(32.dp)
                    .clip(RoundedCornerShape(8.dp))
                    .background(MaterialTheme.minColors.surface2),
                contentAlignment = Alignment.Center,
            ) {
                Icon(icon, null, tint = MaterialTheme.colorScheme.primary, modifier = Modifier.size(18.dp))
            }
        },
        right = { Icon(MinIcons.Chevron, null, tint = MaterialTheme.minColors.text3) },
    )
}
