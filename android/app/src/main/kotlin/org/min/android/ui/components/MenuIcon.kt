// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.components

import androidx.compose.foundation.layout.size
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import org.min.android.R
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

/**
 * Trailing check of a toggled menu item (chat, group and channel mute, the
 * chosen timer). TASK-555: it names its state, which the item's text merges
 * in — a screen reader heard "Mute notifications" whether muted or not.
 */
@Composable
fun MenuCheck() {
    // TASK-719 (design audit #33): one check for "chosen"; the double one means "read".
    Icon(
        MinIcons.Check1,
        stringResource(R.string.menu_item_checked),
        tint = MaterialTheme.minColors.ok,
        modifier = Modifier.size(16.dp),
    )
}
