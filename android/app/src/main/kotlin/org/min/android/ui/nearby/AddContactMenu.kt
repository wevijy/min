// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.nearby

import androidx.compose.foundation.layout.Box
import org.min.android.ui.theme.MinSpacing
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.material3.FloatingActionButton
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import org.min.android.R
import org.min.android.ui.chats.ChatsPlace
import org.min.android.ui.chats.placeTag
import org.min.android.ui.components.MinIcons
import org.min.android.ui.theme.MinPreviewSurface
import org.min.android.ui.theme.MinPreviews
import org.min.android.ui.theme.MinShapes

/**
 * TASK-396: the "Add contact" FAB. TASK-414 (artboard `AddEntry`): it opens
 * the card sheet straight on "Show" — the menu "My QR / Scan / Tap" is gone,
 * Scan is the sheet's other tab and Tap a button on both. [bottomInset]
 * lifts the FAB over the tab bar.
 */
@Composable
internal fun AddContactFab(onClick: () -> Unit, bottomInset: Dp, modifier: Modifier = Modifier) {
    Box(modifier = modifier.fillMaxSize()) {
        FloatingActionButton(
            onClick = onClick,
            shape = MinShapes.fab,
            containerColor = MaterialTheme.colorScheme.primary,
            contentColor = MaterialTheme.colorScheme.onPrimary,
            modifier = Modifier
                .align(Alignment.BottomEnd)
                .padding(end = MinSpacing.s16, bottom = bottomInset + MinSpacing.s16)
                .placeTag(ChatsPlace.ADD_CONTACT_FAB),
        ) {
            Icon(MinIcons.PersonAdd, contentDescription = stringResource(R.string.nearby_add_contact))
        }
    }
}

@MinPreviews
@Composable
private fun AddContactFabPreview() {
    MinPreviewSurface {
        Box(modifier = Modifier.size(width = 360.dp, height = 420.dp)) {
            AddContactFab(onClick = {}, bottomInset = 0.dp)
        }
    }
}
