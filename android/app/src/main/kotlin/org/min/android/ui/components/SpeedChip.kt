// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.components

import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.material3.minimumInteractiveComponentSize
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalConfiguration
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontWeight
import org.min.android.R
import org.min.android.media.PlaybackSpeeds
import org.min.android.ui.theme.MinPreviewSurface
import org.min.android.ui.theme.MinPreviews
import org.min.android.ui.theme.MinShapes
import org.min.android.ui.theme.MinSpacing

/** The pill under a speed label: its ink, faint. */
const val SPEED_GROUND_ALPHA = 0.14f

/** TASK-662: a speed as the player prints it — "1,5×" in Russian, "1.5×" in English. */
@Composable
fun speedLabel(speed: Float): String =
    stringResource(R.string.playback_speed, PlaybackSpeeds.number(speed, LocalConfiguration.current.locales[0]))

/**
 * TASK-662: the speed of a player as a small pill, "1,5×"; a tap changes it
 * ([onClickLabel] says how). [ink] is the label, [ground] the pill.
 *
 * [fullTarget] gives the pill a whole touch target of its own, for a bar
 * with room for it. Off, the layout stays the pill's size (the voice bubble's
 * meta line must not grow when a clip starts) and the touch reaches past it
 * as far as Compose extends a small target.
 */
@Composable
fun SpeedChip(
    speed: Float,
    ink: Color,
    ground: Color,
    onClickLabel: String,
    onClick: () -> Unit,
    modifier: Modifier = Modifier,
    fullTarget: Boolean = true,
) {
    val label = speedLabel(speed)
    val cd = stringResource(R.string.playback_speed_cd, label)
    val target = if (fullTarget) Modifier.minimumInteractiveComponentSize() else Modifier
    Box(
        contentAlignment = Alignment.Center,
        modifier = modifier
            .then(target)
            .clickable(onClickLabel = onClickLabel, role = Role.Button, onClick = onClick)
            .semantics { contentDescription = cd },
    ) {
        Text(
            label,
            color = ink,
            style = MaterialTheme.typography.labelSmall,
            fontWeight = FontWeight.SemiBold,
            maxLines = 1,
            modifier = Modifier
                .clip(MinShapes.statusChip)
                .background(ground)
                .padding(horizontal = MinSpacing.s8),
        )
    }
}

@MinPreviews
@Composable
private fun SpeedChipPreview() {
    MinPreviewSurface {
        Column(verticalArrangement = Arrangement.spacedBy(MinSpacing.s4), modifier = Modifier.padding(MinSpacing.s8)) {
            val ink = MaterialTheme.colorScheme.primary
            PlaybackSpeeds.VOICE.forEach { speed ->
                SpeedChip(speed, ink, ink.copy(alpha = SPEED_GROUND_ALPHA), onClickLabel = "", onClick = {})
            }
        }
    }
}
