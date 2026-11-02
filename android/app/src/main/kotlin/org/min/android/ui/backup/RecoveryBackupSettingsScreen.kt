// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.backup

import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.size
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import org.min.android.R
import org.min.android.ui.components.MinIcons
import org.min.android.ui.components.MinRow
import org.min.android.ui.components.ScreenHeader
import org.min.android.ui.theme.MinDimens
import org.min.android.ui.theme.MinShapes
import org.min.android.ui.theme.minColors

/**
 * U6 FT-10: hub "Recovery and backup". Combines two previously
 * separate items of [SettingsScreen]: the recovery password and
 * the encrypted backup; both lead to the existing screens
 * ([RecoverySettingsScreen] / [BackupSettingsScreen]).
 */
@Composable
fun RecoveryBackupSettingsScreen(
    onBack: () -> Unit,
    onOpenRecovery: () -> Unit,
    onOpenBackup: () -> Unit,
    /** TASK-563: logging out is a visible row here, not only inside the password screen. */
    onLogout: () -> Unit = {},
) {
    Column(
        modifier = Modifier
            .fillMaxSize()
            .background(MaterialTheme.colorScheme.background),
    ) {
        ScreenHeader(title = stringResource(R.string.recovery_backup_title), onBack = onBack)
        Column(modifier = Modifier.background(MaterialTheme.colorScheme.surface)) {
            NavRow(MinIcons.Lock, MaterialTheme.colorScheme.primary, R.string.s_recovery, R.string.s_recovery_sub, onOpenRecovery)
            NavRow(MinIcons.Copy, MaterialTheme.minColors.accent, R.string.s_backup, R.string.s_backup_sub, onOpenBackup)
            NavRow(MinIcons.Logout, MaterialTheme.minColors.text2, R.string.recovery_logout, R.string.recovery_backup_logout_sub, onLogout)
        }
    }
}

/** Navigation row (same style as in [SettingsScreen]). */
@Composable
private fun NavRow(icon: ImageVector, tint: Color, title: Int, sub: Int, onClick: () -> Unit) {
    MinRow(
        title = stringResource(title),
        subtitle = stringResource(sub),
        onClick = onClick,
        left = {
            Box(
                modifier = Modifier
                    .size(MinDimens.rowTile)
                    .clip(MinShapes.rowTile)
                    .background(tint.copy(alpha = 0.15f)),
                contentAlignment = Alignment.Center,
            ) {
                Icon(icon, null, tint = tint, modifier = Modifier.size(20.dp))
            }
        },
        right = { Icon(MinIcons.Chevron, null, tint = MaterialTheme.minColors.text3) },
    )
}
