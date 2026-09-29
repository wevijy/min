// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.components

import androidx.compose.animation.core.animateDpAsState
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.interaction.MutableInteractionSource
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.offset
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.minimumInteractiveComponentSize
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.remember
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.unit.dp
import org.min.android.ui.theme.minColors

/**
 * Переключатель: 44×26 pill, primary/surface2 track, 48 dp touch zone.
 *
 * UI-TELEGRAM-POLISH-V1: knob перекрашен под прототип (`.toggle::after`) —
 * accent-ink на включённом треке, muted на выключенном; было «всегда белый».
 */
@Composable
fun Toggle(
    on: Boolean,
    modifier: Modifier = Modifier,
    enabled: Boolean = true,
    onChange: ((Boolean) -> Unit)? = null,
) {
    val knobX by animateDpAsState(if (on) 21.dp else 3.dp, label = "knob")
    val bg =
        if (on) MaterialTheme.colorScheme.primary else MaterialTheme.minColors.surface2
    val knobColor =
        if (on) MaterialTheme.colorScheme.onPrimary else MaterialTheme.minColors.text2
    // The 44×26 pill is drawn inside a 48 dp touch zone.
    Box(
        modifier = modifier
            .minimumInteractiveComponentSize()
            .then(
                if (onChange != null && enabled) {
                    Modifier.clickable(
                        interactionSource = remember { MutableInteractionSource() },
                        indication = null,
                    ) { onChange(!on) }
                } else {
                    Modifier
                },
            ),
        contentAlignment = Alignment.Center,
    ) {
        Box(
            modifier = Modifier
                .size(44.dp, 26.dp)
                .clip(RoundedCornerShape(13.dp))
                .background(bg),
        ) {
            Box(
                modifier = Modifier
                    .offset(x = knobX, y = 3.dp)
                    .size(20.dp)
                    .clip(CircleShape)
                    .background(knobColor),
            )
        }
    }
}
