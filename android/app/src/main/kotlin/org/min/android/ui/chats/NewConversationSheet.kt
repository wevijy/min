// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.chats

import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.ModalBottomSheet
import androidx.compose.material3.Text
import androidx.compose.material3.rememberModalBottomSheetState
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import org.min.android.R
import org.min.android.ui.components.MinIcons
import org.min.android.ui.theme.MinDimens
import org.min.android.ui.theme.MinShapes
import org.min.android.ui.theme.minColors

/**
 * UX-unified: bottom-sheet New-Conversation FAB. A dumb component — three
 * callbacks, no state at all. All three branches (new chat / new group /
 * new channel) are implemented by reusing the existing flows:
 *
 *  - `onNewChat` — open `NewChatDialog` in the host (the pattern already exists in
 *    `ChatListScreen.showNewChat`).
 *  - `onNewGroup` — navigate to `Routes.GROUPS` (there the FAB →
 *    `CreateGroupDialog`).
 *  - `onNewChannel` — navigate to `Routes.ROSTERS` (there the FAB →
 *    `CreateRosterDialog`).
 *
 * The extra tap "to the router" is an honest tradeoff against duplicating dialogs.
 */
@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun NewConversationSheet(
    onDismiss: () -> Unit,
    onNewChat: () -> Unit,
    onNewGroup: () -> Unit,
    onNewChannel: () -> Unit,
) {
    val sheetState = rememberModalBottomSheetState(skipPartiallyExpanded = true)
    ModalBottomSheet(
        onDismissRequest = onDismiss,
        sheetState = sheetState,
        containerColor = MaterialTheme.colorScheme.surface,
    ) {
        Column(modifier = Modifier.padding(bottom = 24.dp)) {
            Text(
                stringResource(R.string.new_conv_title),
                color = MaterialTheme.colorScheme.onSurface,
                style = MaterialTheme.typography.titleMedium,
                modifier = Modifier.padding(horizontal = 24.dp, vertical = 12.dp),
            )
            SheetOption(
                icon = MinIcons.User,
                title = stringResource(R.string.new_conv_chat_title),
                subtitle = stringResource(R.string.new_conv_chat_sub),
                onClick = onNewChat,
            )
            SheetOption(
                icon = MinIcons.Nearby,
                title = stringResource(R.string.new_conv_group_title),
                subtitle = stringResource(R.string.new_conv_group_sub),
                onClick = onNewGroup,
            )
            SheetOption(
                icon = MinIcons.Chat,
                title = stringResource(R.string.new_conv_channel_title),
                subtitle = stringResource(R.string.new_conv_channel_sub),
                onClick = onNewChannel,
            )
        }
    }
}

@Composable
private fun SheetOption(
    icon: ImageVector,
    title: String,
    subtitle: String,
    onClick: () -> Unit,
) {
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .clickable(onClick = onClick)
            .padding(horizontal = 20.dp, vertical = 14.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(16.dp),
    ) {
        Box(
            modifier = Modifier
                .size(MinDimens.rowTile)
                .clip(MinShapes.rowTile)
                .background(MaterialTheme.minColors.surface2),
            contentAlignment = Alignment.Center,
        ) {
            Icon(
                icon,
                contentDescription = null,
                tint = MaterialTheme.colorScheme.primary,
                modifier = Modifier.size(22.dp),
            )
        }
        Column(modifier = Modifier.weight(1f)) {
            Text(
                title,
                color = MaterialTheme.colorScheme.onSurface,
                style = MaterialTheme.typography.titleMedium,
            )
            Text(
                subtitle,
                color = MaterialTheme.minColors.text2,
                style = MaterialTheme.typography.bodySmall,
            )
        }
    }
}
