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
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.compositeOver
import androidx.compose.ui.graphics.graphicsLayer
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.unit.dp
import org.min.android.R
import org.min.android.ui.theme.MinMotion
import org.min.android.ui.theme.MinShapes
import org.min.android.ui.theme.minColors

/**
 * UI-REDESIGN M1: compact status chip under the "Chats" title (design track).
 * Replaces the full-width network banner on the main screen; tapping it leads to
 * "Nearby", the single home of connectivity.
 *
 * Three states. Green "Online" requires an internet reachability signal,
 * which [org.min.android.service.NodeUiState] does not provide yet, so it is shown only
 * on an explicit `online = true` (forward-looking). Otherwise: peers>0 → amber
 * "Local" (pulsing), peers==0 → calm "No network".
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
    // TASK-394: a status tone, so it stays the brand amber under any accent
    // (its contrast is measured for that tone, StatusChipAccessTest).
    NetState.Local -> MaterialTheme.minColors.brand
    NetState.Offline -> MaterialTheme.minColors.text2
}

@Composable
private fun Dot(color: Color, modifier: Modifier) {
    Box(
        modifier = modifier
            .size(7.dp)
            .clip(CircleShape)
            .background(color),
    )
}

/** Alpha is read in the draw layer, so a frame does not recompose the chip. */
@Composable
private fun PulsingDot(color: Color) {
    val pulse = rememberInfiniteTransition(label = "chip").animateFloat(
        initialValue = 0.45f,
        targetValue = 1f,
        animationSpec = infiniteRepeatable(tween(MinMotion.PULSE_MS), RepeatMode.Reverse),
        label = "pulse",
    )
    Dot(color, Modifier.graphicsLayer { alpha = pulse.value })
}

/** Colours of the chip: state [tone] for the dot, a wash of it behind, and the label ink. */
internal data class StatusChipColors(val tone: Color, val background: Color, val label: Color)

/**
 * The label is plain text ink, not the state tone: accent on its own faint
 * wash read 3.0:1 in the light theme (TASK-190). The dot and the wash still
 * carry the state.
 */
@Composable
internal fun statusChipColors(state: NetState): StatusChipColors {
    val tone = netStateColor(state)
    return StatusChipColors(
        tone = tone,
        background = tone.copy(alpha = 0.14f).compositeOver(MaterialTheme.colorScheme.background),
        label = MaterialTheme.colorScheme.onSurface,
    )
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
    val colors = statusChipColors(state)
    val color = colors.tone
    val label = when (state) {
        NetState.Online -> stringResource(R.string.status_online, peerCount)
        NetState.Local -> stringResource(R.string.status_local, peerCount)
        NetState.Offline -> stringResource(R.string.status_offline)
    }
    Row(
        modifier = modifier
            .clip(MinShapes.statusChip)
            // TASK-190: a button to TalkBack. The visible chip stays about 22 dp;
            // Compose widens the touch area of a small clickable to 48 dp.
            .clickable(role = Role.Button, onClick = onClick)
            .background(colors.background)
            .padding(horizontal = 8.dp, vertical = 3.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(6.dp),
    ) {
        // TASK-190: the dot pulses only in the Local state and when the
        // system allows animations.
        if (state == NetState.Local && !rememberReduceMotion()) {
            PulsingDot(color)
        } else {
            Dot(color, Modifier)
        }
        Text(
            text = label,
            color = colors.label,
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
