// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.components

import androidx.compose.foundation.layout.size
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.unit.dp
import org.min.android.ui.theme.minColors

/**
 * Leading glyph of a menu item (TASK-182 item 5), prototype `.menu-item .ic`:
 * 18 dp, muted; a destructive item ([stop]) takes the stop colour with its text.
 * Decorative — the item's text is the accessible label.
 */
@Composable
fun MenuIcon(icon: ImageVector, stop: Boolean = false) {
    Icon(
        icon,
        contentDescription = null,
        tint = if (stop) MaterialTheme.colorScheme.error else MaterialTheme.minColors.text2,
        modifier = Modifier.size(18.dp),
    )
}

/** Trailing check of a toggled menu item (chat, group and channel mute). */
@Composable
fun MenuCheck() {
    Icon(
        MinIcons.Check2,
        null,
        tint = MaterialTheme.minColors.ok,
        modifier = Modifier.size(16.dp),
    )
}
