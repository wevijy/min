// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.components

import androidx.compose.animation.core.RepeatMode
import androidx.compose.animation.core.animateFloat
import androidx.compose.animation.core.infiniteRepeatable
import androidx.compose.animation.core.rememberInfiniteTransition
import androidx.compose.animation.core.tween
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.alpha
import androidx.compose.ui.draw.clip
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.compose.ui.res.stringResource
import org.min.android.R
import org.min.android.ui.theme.minColors
import androidx.compose.foundation.layout.Column
import org.min.android.ui.theme.MinPreviewSurface
import org.min.android.ui.theme.MinPreviews

/**
 * Полоса сетевого статуса (Min.html NetworkBanner, Variant A). Маппинг 4d:
 * peers=0 → None (err); peers>0 → Local (accent, пульсирующая точка).
 * Online (bridge) не в MVP.
 */
@Composable
fun NetworkBanner(peerCount: Int, modifier: Modifier = Modifier) {
    val local = peerCount > 0
    val dotColor = if (local) MaterialTheme.minColors.accent else MaterialTheme.colorScheme.error
    val label =
        if (local) stringResource(R.string.ban_local, peerCount)
        else stringResource(R.string.ban_none)
    val pulse by rememberInfiniteTransition(label = "ban").animateFloat(
        initialValue = 0.45f,
        targetValue = 1f,
        animationSpec = infiniteRepeatable(tween(900), RepeatMode.Reverse),
        label = "pulse",
    )
    Row(
        modifier = modifier
            .fillMaxWidth()
            .background(dotColor.copy(alpha = 0.14f))
            .padding(horizontal = 16.dp, vertical = 10.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(10.dp),
    ) {
        Box(
            modifier = Modifier
                .size(8.dp)
                .clip(CircleShape)
                .background(dotColor)
                .alpha(if (local) pulse else 1f),
        )
        Text(text = label, color = MaterialTheme.colorScheme.onSurface, fontSize = 13.sp)
    }
}

@MinPreviews
@Composable
private fun NetworkBannerPreview() {
    MinPreviewSurface {
        Column {
            NetworkBanner(peerCount = 0)
            NetworkBanner(peerCount = 3)
        }
    }
}
