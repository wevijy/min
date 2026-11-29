// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.chat

import androidx.compose.foundation.layout.PaddingValues
import org.min.android.ui.theme.MinSpacing
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.ModalBottomSheet
import androidx.compose.material3.Text
import androidx.compose.material3.rememberModalBottomSheetState
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import org.min.android.R
import org.min.android.ui.chats.SheetOption
import org.min.android.ui.components.MinIcons
import org.min.android.ui.nearby.ContactListRow
import org.min.android.ui.nearby.ContactRow
import org.min.android.ui.nearby.Presence
import org.min.android.ui.theme.MinPreviewSurface
import org.min.android.ui.theme.MinPreviews

/**
 * TASK-457: where "Forward" sends a message, as in Telegram: "Favorites"
 * first on its own row ([showSaved] is off inside Favorites itself), then
 * the contacts.
 */
@OptIn(ExperimentalMaterial3Api::class)
@Composable
internal fun ForwardSheet(
    showSaved: Boolean,
    contacts: List<ContactRow>,
    onDismiss: () -> Unit,
    onSaved: () -> Unit,
    onContact: (ContactRow) -> Unit,
) {
    ModalBottomSheet(
        onDismissRequest = onDismiss,
        sheetState = rememberModalBottomSheetState(skipPartiallyExpanded = true),
        containerColor = MaterialTheme.colorScheme.surface,
    ) {
        ForwardTargetList(showSaved, contacts, onSaved, onContact)
    }
}

/** The sheet's content, apart from the sheet so a preview renders it. */
@Composable
internal fun ForwardTargetList(
    showSaved: Boolean,
    contacts: List<ContactRow>,
    onSaved: () -> Unit,
    onContact: (ContactRow) -> Unit,
) {
    LazyColumn(contentPadding = PaddingValues(bottom = MinSpacing.s24)) {
        item(key = "title") {
            Text(
                stringResource(R.string.forward_title),
                color = MaterialTheme.colorScheme.onSurface,
                style = MaterialTheme.typography.titleMedium,
                modifier = Modifier.padding(horizontal = MinSpacing.s24, vertical = MinSpacing.s12),
            )
        }
        if (showSaved) {
            item(key = "saved") {
                SheetOption(
                    icon = MinIcons.Bookmark,
                    title = stringResource(R.string.saved_title),
                    subtitle = stringResource(R.string.saved_subtitle),
                    onClick = onSaved,
                )
            }
        }
        items(contacts, key = { it.hash }) { row ->
            ContactListRow(row = row, onClick = { onContact(row) })
        }
    }
}

@MinPreviews
@Composable
private fun ForwardTargetListPreview() {
    MinPreviewSurface {
        ForwardTargetList(
            showSaved = true,
            contacts = listOf(
                ContactRow("aa01", "Алиса", Presence.Far),
                ContactRow("bb02", "Константин Константинопольский-Задунайский", Presence.Away(0L)),
            ),
            onSaved = {},
            onContact = {},
        )
    }
}
