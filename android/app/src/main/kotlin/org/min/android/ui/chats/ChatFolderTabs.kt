// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.chats

import androidx.compose.foundation.background
import org.min.android.ui.theme.MinSpacing
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.defaultMinSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.selection.selectable
import androidx.compose.foundation.selection.selectableGroup
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import org.min.android.R
import org.min.android.ui.theme.MinDimens
import org.min.android.ui.theme.MinShapes
import org.min.android.ui.theme.minColors
import org.min.android.ui.theme.softFill

/**
 * UI-REDESIGN M1: Telegram-style folder tabs over the feed (design track).
 * Filters the unified feed by [FeedItem] type. "All" = all; "Personal" = Direct;
 * "Groups" = Group; "Channels" = Channel.
 */
enum class ChatFolder(val labelRes: Int) {
    All(R.string.folder_all),
    Direct(R.string.folder_direct),
    Groups(R.string.folder_groups),
    Channels(R.string.folder_channels),
}

/** Test tag of the selected folder's fill. */
internal const val FOLDER_INDICATOR_TAG = "chat-folder-indicator"

/** TASK-455: the folders shown as tabs; "Groups" and "Channels" only with [GROUPS_AND_CHANNELS_SHOWN]. */
internal fun chatFolders(groupsAndChannels: Boolean = GROUPS_AND_CHANNELS_SHOWN): List<ChatFolder> =
    if (groupsAndChannels) ChatFolder.entries else listOf(ChatFolder.All, ChatFolder.Direct)

/** The folder saved at [index], or "All" when that folder is not among [folders]. */
internal fun shownFolder(index: Int, folders: List<ChatFolder>): ChatFolder =
    ChatFolder.entries.getOrNull(index)?.takeIf { it in folders } ?: ChatFolder.All

/** The feed under [folder]. "All" is the feed unfiltered, groups and channels included. */
internal fun List<FeedItem>.inFolder(folder: ChatFolder): List<FeedItem> = when (folder) {
    ChatFolder.All -> this
    ChatFolder.Direct -> filterIsInstance<FeedItem.Direct>()
    ChatFolder.Groups -> filterIsInstance<FeedItem.Group>()
    ChatFolder.Channels -> filterIsInstance<FeedItem.Channel>()
}

/**
 * TASK-676 (decision 1): the folders are tabs only once there is a group or
 * a channel to tell apart; before that "All" and "Personal" are one list.
 */
internal fun folderTabsShown(feed: List<FeedItem>): Boolean = feed.any { it !is FeedItem.Direct }

/**
 * TASK-676 (design page `chats-v1` §1.7): the folders as pills — the
 * selected one filled in the primary tone, each with its unread count.
 */
@Composable
fun ChatFolderTabs(
    selected: ChatFolder,
    onSelect: (ChatFolder) -> Unit,
    counts: Map<ChatFolder, Int>,
    modifier: Modifier = Modifier,
    folders: List<ChatFolder> = chatFolders(),
) {
    Row(
        modifier = modifier
            .fillMaxWidth()
            .horizontalScroll(rememberScrollState())
            .padding(horizontal = MinSpacing.s12)
            .selectableGroup()
            .placeTag(ChatsPlace.FOLDER_TABS),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(MinSpacing.s8),
    ) {
        folders.forEach { folder ->
            val active = folder == selected
            val count = counts[folder] ?: 0
            Box(
                modifier = Modifier
                    .clip(CircleShape)
                    // TASK-190: a tab with its selected state and a 48 dp target.
                    .selectable(selected = active, role = Role.Tab, onClick = { onSelect(folder) })
                    .heightIn(min = MinDimens.touchTarget),
                contentAlignment = Alignment.Center,
            ) {
                Row(
                    modifier = Modifier
                        .then(if (active) Modifier.testTag(FOLDER_INDICATOR_TAG) else Modifier)
                        .clip(CircleShape)
                        .background(if (active) softFill(MaterialTheme.colorScheme.primary) else MaterialTheme.minColors.surface2)
                        .padding(horizontal = MinSpacing.s16, vertical = MinSpacing.s8),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(MinSpacing.s8),
                ) {
                    Text(
                        text = stringResource(folder.labelRes),
                        color = if (active) MaterialTheme.colorScheme.primary else MaterialTheme.minColors.text2,
                        style = MaterialTheme.typography.labelLarge,
                        fontWeight = if (active) FontWeight.SemiBold else FontWeight.Medium,
                    )
                    if (count > 0) {
                        Box(
                            modifier = Modifier
                                .clip(MinShapes.folderCount)
                                .background(
                                    if (active) MaterialTheme.colorScheme.primary
                                    else MaterialTheme.minColors.text2.copy(alpha = 0.18f),
                                )
                                .defaultMinSize(minWidth = 17.dp, minHeight = 17.dp)
                                .padding(horizontal = MinSpacing.s4)
                                .placeTag(ChatsPlace.FOLDER_COUNT),
                            contentAlignment = Alignment.Center,
                        ) {
                            Text(
                                text = count.toString(),
                                color = if (active) MaterialTheme.colorScheme.onPrimary
                                else MaterialTheme.minColors.text2,
                                style = MaterialTheme.typography.labelSmall,
                            )
                        }
                    }
                }
            }
        }
    }
}
