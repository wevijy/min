// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.components

import androidx.compose.animation.core.RepeatMode
import androidx.compose.animation.core.animateFloat
import androidx.compose.animation.core.infiniteRepeatable
import androidx.compose.animation.core.rememberInfiniteTransition
import androidx.compose.animation.core.tween
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.alpha
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import org.min.android.R
import org.min.android.ui.theme.minColors

/**
 * UI-REDESIGN M1: компактный статус-чип под заголовком «Чаты» (design-track).
 * Заменяет полноширинный [NetworkBanner] на главном экране и ведёт тапом в
 * «Поблизости» — единственный дом связи.
 *
 * Три состояния. Зелёный «В сети» требует сигнала достижимости интернета,
 * которого в [org.min.android.service.NodeUiState] пока нет → выводится только
 * при явном `online = true` (forward-looking). Иначе: peers>0 → amber
 * «Локально» (пульс), peers==0 → спокойный «Нет сети».
 */
enum class NetState { Online, Local, Offline }

/**
 * Tone of a network state. No peers is a normal state of a mesh messenger
 * (messages wait and leave later), so it takes the quiet text tone, not the
 * error colour (TASK-190).
 */
@Composable
internal fun netStateColor(state: NetState): Color = when (state) {
    NetState.Online -> MaterialTheme.minColors.ok
    NetState.Local -> MaterialTheme.minColors.accent
    NetState.Offline -> MaterialTheme.minColors.text2
}

@Composable
fun StatusChip(
    peerCount: Int,
    onClick: () -> Unit,
    modifier: Modifier = Modifier,
    online: Boolean = false,
) {
    val state = when {
        online -> NetState.Online
        peerCount > 0 -> NetState.Local
        else -> NetState.Offline
    }
    val color = netStateColor(state)
    val label = when (state) {
        NetState.Online -> stringResource(R.string.status_online, peerCount)
        NetState.Local -> stringResource(R.string.status_local, peerCount)
        NetState.Offline -> stringResource(R.string.status_offline)
    }
    val pulse by rememberInfiniteTransition(label = "chip").animateFloat(
        initialValue = 0.45f,
        targetValue = 1f,
        animationSpec = infiniteRepeatable(tween(900), RepeatMode.Reverse),
        label = "pulse",
    )
    Row(
        modifier = modifier
            .clip(RoundedCornerShape(11.dp))
            .clickable(onClick = onClick)
            .background(color.copy(alpha = 0.14f))
            .padding(horizontal = 8.dp, vertical = 3.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(6.dp),
    ) {
        Box(
            modifier = Modifier
                .size(7.dp)
                .clip(CircleShape)
                .background(color)
                .alpha(if (state == NetState.Local) pulse else 1f),
        )
        Text(
            text = label,
            color = color,
            style = MaterialTheme.typography.labelMedium,
        )
        Icon(
            imageVector = MinIcons.Chevron,
            contentDescription = null,
            tint = color.copy(alpha = 0.6f),
            modifier = Modifier.size(14.dp),
        )
    }
}
