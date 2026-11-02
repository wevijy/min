// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.components

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import org.min.android.ui.chats.ChatFolder
import org.min.android.ui.chats.ChatFolderTabs
import org.min.android.ui.theme.MinPreviewSurface
import org.min.android.ui.theme.MinPreviews

/**
 * TASK-186: the shared controls on one render, so a change to the shape,
 * spacing or motion tokens in `ui/theme/` shows up in `scripts/ui-snapshot.sh`.
 * Placeholder labels are not user-facing.
 */
@MinPreviews
@Composable
private fun SharedControlsPreview() {
    MinPreviewSurface {
        Column(
            modifier = Modifier.padding(vertical = 8.dp),
            verticalArrangement = Arrangement.spacedBy(8.dp),
        ) {
            ChatFolderTabs(
                selected = ChatFolder.Direct,
                onSelect = {},
                counts = mapOf(ChatFolder.All to 3, ChatFolder.Direct to 12),
            )
            Column(
                modifier = Modifier.padding(horizontal = 16.dp),
                verticalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                StatusChip(peerCount = 0, onClick = {})
                StatusChip(peerCount = 2, onClick = {})
                StatusChip(peerCount = 2, onClick = {}, online = true)
            }
            Row(
                modifier = Modifier.padding(horizontal = 16.dp),
                horizontalArrangement = Arrangement.spacedBy(8.dp),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                PillButton(text = "Pill", onClick = {}, primary = true)
                PillButton(text = "Pill", onClick = {})
                Switch(checked = true, onCheckedChange = null)
                Switch(checked = false, onCheckedChange = null)
            }
            Row(
                modifier = Modifier.padding(horizontal = 16.dp),
                horizontalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                DialogPrimaryButton(onClick = {}, modifier = Modifier.weight(1f)) { Text("OK") }
                DialogGhostButton(onClick = {}, modifier = Modifier.weight(1f)) { Text("Cancel") }
            }
            BottomTabBar(current = MinTab.Chats.route, onTab = {})
        }
    }
}
