// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.chats

import androidx.compose.foundation.background
import org.min.android.ui.theme.MinSpacing
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.defaultMinSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.selection.selectable
import androidx.compose.foundation.selection.selectableGroup
import androidx.compose.material3.HorizontalDivider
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

/**
 * UI-REDESIGN M1: Telegram-style folder tabs over the feed (design track).
 * Filters the unified feed by [FeedItem] type. "All" = all; "Personal" = Direct;
 * "Groups" = Group; "Channels" = Channel. The active tab has a teal underline
 * + a filled counter badge.
 */
enum class ChatFolder(val labelRes: Int) {
    All(R.string.folder_all),
    Direct(R.string.folder_direct),
    Groups(R.string.folder_groups),
    Channels(R.string.folder_channels),
}

/** Test tag of the selected folder's underline. */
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

@Composable
fun ChatFolderTabs(
    selected: ChatFolder,
    onSelect: (ChatFolder) -> Unit,
    counts: Map<ChatFolder, Int>,
    modifier: Modifier = Modifier,
    folders: List<ChatFolder> = chatFolders(),
) {
    Column(modifier = modifier.fillMaxWidth()) {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .horizontalScroll(rememberScrollState())
                .padding(horizontal = MinSpacing.s8)
                .selectableGroup(),
            verticalAlignment = Alignment.Bottom,
        ) {
            folders.forEach { folder ->
                val active = folder == selected
                val tint =
                    if (active) MaterialTheme.colorScheme.primary else MaterialTheme.minColors.text2
                val count = counts[folder] ?: 0
                Box(
                    modifier = Modifier
                        .clip(MinShapes.segmentButton)
                        // TASK-190: a tab with its selected state and a 48 dp target.
                        .selectable(selected = active, role = Role.Tab, onClick = { onSelect(folder) })
                        .heightIn(min = MinDimens.touchTarget),
                    contentAlignment = Alignment.CenterStart,
                ) {
                    Row(
                        // The padding is the label's, so the underline below
                        // can sit on the tab's own bottom edge.
                        modifier = Modifier.padding(horizontal = MinSpacing.s12, vertical = MinSpacing.s12),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(MinSpacing.s8),
                    ) {
                        Text(
                            text = stringResource(folder.labelRes),
                            color = tint,
                            style = MaterialTheme.typography.titleMedium,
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
                                    .padding(horizontal = MinSpacing.s4),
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
                    if (active) {
                        // `fillMaxWidth()` straight in the tab measured 0 dp: the
                        // scrolled row gives an unbounded width. The tab's own
                        // size, taken after measuring the label, bounds it.
                        Box(
                            modifier = Modifier.matchParentSize(),
                            contentAlignment = Alignment.BottomCenter,
                        ) {
                            Box(
                                modifier = Modifier
                                    .padding(horizontal = MinSpacing.s8)
                                    .fillMaxWidth()
                                    .height(3.dp)
                                    .testTag(FOLDER_INDICATOR_TAG)
                                    .clip(MinShapes.folderIndicator)
                                    .background(MaterialTheme.colorScheme.primary),
                            )
                        }
                    }
                }
            }
        }
        HorizontalDivider(color = MaterialTheme.minColors.border, thickness = 1.dp)
    }
}
