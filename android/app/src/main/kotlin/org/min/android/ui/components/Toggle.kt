// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.components

import androidx.compose.animation.core.animateDpAsState
import androidx.compose.foundation.background
import androidx.compose.foundation.interaction.MutableInteractionSource
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.offset
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.selection.toggleable
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.minimumInteractiveComponentSize
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.remember
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.unit.dp
import org.min.android.ui.theme.MinMotion
import org.min.android.ui.theme.MinShapes
import org.min.android.ui.theme.minColors

/**
 * Switch: 44×26 pill, primary/surface2 track, 48 dp touch zone.
 *
 * UI-TELEGRAM-POLISH-V1: knob recolored to match the prototype (`.toggle::after`) —
 * accent-ink on the enabled track, muted on the disabled one; previously it was "always white".
 *
 * TASK-190: with [onChange] it is a switch for TalkBack (role and on/off
 * state). Inside a row that toggles as a whole, pass no [onChange] and put
 * [switchRow] on the row instead — one focus stop per control.
 */
@Composable
fun Toggle(
    on: Boolean,
    modifier: Modifier = Modifier,
    enabled: Boolean = true,
    onChange: ((Boolean) -> Unit)? = null,
) {
    val knobX by animateDpAsState(if (on) 21.dp else 3.dp, animationSpec = MinMotion.state(), label = "knob")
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
                    Modifier.toggleable(
                        value = on,
                        interactionSource = remember { MutableInteractionSource() },
                        indication = null,
                        role = Role.Switch,
                        onValueChange = onChange,
                    )
                } else {
                    Modifier
                },
            ),
        contentAlignment = Alignment.Center,
    ) {
        Box(
            modifier = Modifier
                .size(44.dp, 26.dp)
                .clip(MinShapes.toggle)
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

/**
 * TASK-190: makes a whole row the switch — role, on/off state and one focus
 * stop. The [Toggle] inside the row is then display-only (no `onChange`).
 */
fun Modifier.switchRow(on: Boolean, enabled: Boolean = true, onChange: (Boolean) -> Unit): Modifier =
    toggleable(value = on, enabled = enabled, role = Role.Switch, onValueChange = onChange)
