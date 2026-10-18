// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.nearby

import androidx.compose.animation.AnimatedVisibility
import androidx.compose.animation.fadeIn
import androidx.compose.animation.fadeOut
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.interaction.MutableInteractionSource
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.material3.FloatingActionButton
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.remember
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import org.min.android.R
import org.min.android.ui.components.MinIcons
import org.min.android.ui.theme.MinPreviewSurface
import org.min.android.ui.theme.MinPreviews
import org.min.android.ui.theme.MinShapes
import org.min.android.ui.theme.minColors

/**
 * TASK-396: the "Add contact" FAB and the menu it opens (artboard
 * `Segmented`, menu open): my QR card, scanning a card, or the tap. The
 * scrim covers the whole screen and closes the menu; Back closes it too
 * (the host's `BackHandler`). [bottomInset] lifts the FAB over the tab bar.
 */
@Composable
internal fun AddContactMenu(
    open: Boolean,
    onToggle: () -> Unit,
    onDismiss: () -> Unit,
    onMyQr: () -> Unit,
    onScan: () -> Unit,
    onTap: () -> Unit,
    bottomInset: Dp,
    modifier: Modifier = Modifier,
) {
    val closeLabel = stringResource(R.string.nearby_menu_close)
    Box(modifier = modifier.fillMaxSize()) {
        AnimatedVisibility(visible = open, enter = fadeIn(), exit = fadeOut()) {
            Box(
                modifier = Modifier
                    .fillMaxSize()
                    .background(MaterialTheme.colorScheme.scrim.copy(alpha = SCRIM_ALPHA))
                    .clickable(
                        interactionSource = remember { MutableInteractionSource() },
                        indication = null,
                        onClick = onDismiss,
                    )
                    .semantics { contentDescription = closeLabel },
            )
        }
        Column(
            modifier = Modifier
                .align(Alignment.BottomEnd)
                .padding(end = 16.dp, bottom = bottomInset + 16.dp),
            horizontalAlignment = Alignment.End,
            verticalArrangement = Arrangement.spacedBy(12.dp),
        ) {
            if (open) {
                Column(
                    modifier = Modifier
                        .width(232.dp)
                        .clip(MinShapes.popupMenu)
                        .background(MaterialTheme.minColors.surface2)
                        .border(BorderStroke(1.dp, MaterialTheme.minColors.border), MinShapes.popupMenu)
                        .padding(6.dp),
                    verticalArrangement = Arrangement.spacedBy(2.dp),
                ) {
                    MenuItem(MinIcons.Qr, stringResource(R.string.nearby_menu_my_qr), onMyQr)
                    MenuItem(MinIcons.Scan, stringResource(R.string.nearby_menu_scan), onScan)
                    MenuItem(MinIcons.Tap, stringResource(R.string.nearby_menu_tap), onTap)
                }
            }
            FloatingActionButton(
                onClick = onToggle,
                shape = MinShapes.fab,
                containerColor = MaterialTheme.colorScheme.primary,
                contentColor = MaterialTheme.colorScheme.onPrimary,
            ) {
                Icon(
                    if (open) MinIcons.X else MinIcons.PersonAdd,
                    contentDescription = stringResource(R.string.nearby_add_contact),
                )
            }
        }
    }
}

@Composable
private fun MenuItem(icon: ImageVector, label: String, onClick: () -> Unit) {
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .heightIn(min = 52.dp)
            .clip(MinShapes.avatarTile)
            .clickable(role = Role.Button, onClick = onClick)
            .padding(horizontal = 12.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        Icon(icon, contentDescription = null, tint = MaterialTheme.minColors.accent, modifier = Modifier.size(24.dp))
        Text(
            label,
            color = MaterialTheme.colorScheme.onSurface,
            style = MaterialTheme.typography.bodyLarge,
            maxLines = 2,
            overflow = TextOverflow.Ellipsis,
        )
    }
}

/** Dimming under the open menu (artboard `Segmented`: `.55`). */
private const val SCRIM_ALPHA = 0.55f

@MinPreviews
@Composable
private fun AddContactMenuPreview() {
    MinPreviewSurface {
        Box(modifier = Modifier.size(width = 360.dp, height = 420.dp)) {
            AddContactMenu(
                open = true,
                onToggle = {},
                onDismiss = {},
                onMyQr = {},
                onScan = {},
                onTap = {},
                bottomInset = 0.dp,
            )
        }
    }
}
