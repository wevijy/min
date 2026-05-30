package org.min.android.ui.backup

import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import org.min.android.R
import org.min.android.ui.components.MinIcons
import org.min.android.ui.components.MinRow
import org.min.android.ui.components.ScreenHeader
import org.min.android.ui.theme.minColors

/**
 * U6 FT-10: хаб «Восстановление и резервная копия». Объединяет два прежде
 * разрозненных пункта [SettingsScreen]: пароль восстановления и
 * зашифрованный бэкап — оба ведут в существующие экраны
 * ([RecoverySettingsScreen] / [BackupSettingsScreen]).
 */
@Composable
fun RecoveryBackupSettingsScreen(
    onBack: () -> Unit,
    onOpenRecovery: () -> Unit,
    onOpenBackup: () -> Unit,
) {
    Column(
        modifier = Modifier
            .fillMaxSize()
            .background(MaterialTheme.colorScheme.background),
    ) {
        ScreenHeader(title = stringResource(R.string.recovery_backup_title), onBack = onBack)
        Column(modifier = Modifier.background(MaterialTheme.colorScheme.surface)) {
            NavRow(MinIcons.User, R.string.s_recovery, R.string.s_recovery_sub, onOpenRecovery)
            NavRow(MinIcons.Copy, R.string.s_backup, R.string.s_backup_sub, onOpenBackup)
        }
    }
}

/** Строка-переход (тот же стиль, что в [SettingsScreen]). */
@Composable
private fun NavRow(icon: ImageVector, title: Int, sub: Int, onClick: () -> Unit) {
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
