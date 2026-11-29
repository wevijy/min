// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.components

import androidx.compose.foundation.background
import org.min.android.ui.theme.MinSpacing
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.selection.selectable
import androidx.compose.foundation.selection.selectableGroup
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import org.min.android.ui.theme.MinDimens
import org.min.android.ui.theme.MinShapes
import org.min.android.ui.theme.minColors

/**
 * TASK-396: a full-width segmented switch between panes ("Nearby | Contacts",
 * "Show | Scan"). Each segment is a tab with a selected state and a 48 dp
 * target; the track takes [track] so it reads on the page and in a sheet.
 */
@Composable
fun MinSegmented(
    options: List<String>,
    selected: Int,
    onSelect: (Int) -> Unit,
    modifier: Modifier = Modifier,
    track: Color = MaterialTheme.colorScheme.surface,
) {
    Row(
        modifier = modifier
            .fillMaxWidth()
            .clip(MinShapes.segment)
            .background(track)
            .padding(horizontal = MinSpacing.s2)
            .selectableGroup(),
    ) {
        options.forEachIndexed { i, label ->
            val active = i == selected
            // The 4 dp inset lives inside each segment, so the whole 48 dp
            // strip is the touch target (as in `SegmentRow`, TASK-190).
            Box(
                modifier = Modifier
                    .weight(1f)
                    .heightIn(min = MinDimens.touchTarget)
                    .selectable(selected = active, role = Role.Tab, onClick = { onSelect(i) })
                    .padding(vertical = MinSpacing.s4, horizontal = MinSpacing.s2)
                    .clip(MinShapes.segmentButton)
                    .background(if (active) MaterialTheme.minColors.border else Color.Transparent)
                    .padding(horizontal = MinSpacing.s8),
                contentAlignment = Alignment.Center,
            ) {
                Text(
                    label,
                    color = if (active) MaterialTheme.colorScheme.onSurface else MaterialTheme.minColors.text2,
                    style = MaterialTheme.typography.labelLarge,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                )
            }
        }
    }
}
