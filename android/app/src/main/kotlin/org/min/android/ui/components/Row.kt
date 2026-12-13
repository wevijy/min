// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.components

import androidx.compose.ui.semantics.Role
import androidx.compose.foundation.clickable
import org.min.android.ui.theme.MinSpacing
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.Column
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import org.min.android.ui.theme.minColors

/** [MinRow]'s titleMaxLines for a name someone else chose. */
const val FOREIGN_NAME_MAX_LINES = 2

/**
 * Min's universal list-row string, from Min.html: left | (title/sub) | right.
 * padding 12×16 (dense 8×16), gap 12, optional onClick.
 *
 * TASK-453: the title and the subtitle wrap, as in the system settings — a
 * cut explanation left a setting unreadable, and a two-line cap still cut a
 * Russian title at font 1.3 («Просить не пересылать мои сооб…»). A row
 * whose subtitle is one line by meaning (an address, a hash) passes
 * [subtitleMaxLines] = 1 itself, and a row titled by a name someone else
 * chose (a contact, a channel, a node) passes [FOREIGN_NAME_MAX_LINES], so a long
 * name cannot take over the screen.
 */
@Composable
fun MinRow(
    title: String,
    modifier: Modifier = Modifier,
    titleMaxLines: Int = Int.MAX_VALUE,
    subtitle: String? = null,
    subtitleMaxLines: Int = Int.MAX_VALUE,
    dense: Boolean = false,
    onClick: (() -> Unit)? = null,
    left: (@Composable () -> Unit)? = null,
    right: (@Composable () -> Unit)? = null,
) {
    Row(
        modifier = modifier
            .fillMaxWidth()
            .then(if (onClick != null) Modifier.clickable(role = Role.Button, onClick = onClick) else Modifier)
            // TASK-719 (design audit №48): dense was 12 as well and changed nothing.
            .padding(horizontal = MinSpacing.s16, vertical = if (dense) MinSpacing.s8 else MinSpacing.s12),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(MinSpacing.s12),
    ) {
        left?.invoke()
        Column(modifier = Modifier.weight(1f)) {
            Text(
                text = title,
                color = MaterialTheme.colorScheme.onSurface,
                // TASK-190: type from the theme scale, not size literals.
                style = MaterialTheme.typography.labelLarge,
                maxLines = titleMaxLines,
                overflow = TextOverflow.Ellipsis,
            )
            if (subtitle != null) {
                Text(
                    text = subtitle,
                    color = MaterialTheme.minColors.text2,
                    style = MaterialTheme.typography.bodySmall,
                    maxLines = subtitleMaxLines,
                    overflow = TextOverflow.Ellipsis,
                )
            }
        }
        right?.invoke()
    }
}

