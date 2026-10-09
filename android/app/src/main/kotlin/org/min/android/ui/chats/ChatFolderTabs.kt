// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.chats

import androidx.compose.foundation.background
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

@Composable
fun ChatFolderTabs(
    selected: ChatFolder,
    onSelect: (ChatFolder) -> Unit,
    counts: Map<ChatFolder, Int>,
    modifier: Modifier = Modifier,
) {
    Column(modifier = modifier.fillMaxWidth()) {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .horizontalScroll(rememberScrollState())
                .padding(horizontal = 8.dp)
                .selectableGroup(),
            verticalAlignment = Alignment.Bottom,
        ) {
            ChatFolder.entries.forEach { folder ->
                val active = folder == selected
                val tint =
                    if (active) MaterialTheme.colorScheme.primary else MaterialTheme.minColors.text2
                val count = counts[folder] ?: 0
                Box(
                    modifier = Modifier
                        .clip(MinShapes.segmentButton)
                        // TASK-190: a tab with its selected state and a 48 dp target.
                        .selectable(selected = active, role = Role.Tab, onClick = { onSelect(folder) })
                        .heightIn(min = MinDimens.touchTarget)
                        .padding(horizontal = 13.dp, vertical = 11.dp),
                    contentAlignment = Alignment.CenterStart,
                ) {
                    Row(
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(6.dp),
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
                                    .padding(horizontal = 5.dp),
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
                        Box(
                            modifier = Modifier
                                .align(Alignment.BottomCenter)
                                .padding(horizontal = 2.dp)
                                .fillMaxWidth()
                                .height(3.dp)
                                .clip(MinShapes.folderIndicator)
                                .background(MaterialTheme.colorScheme.primary),
                        )
                    }
                }
            }
        }
        HorizontalDivider(color = MaterialTheme.minColors.border, thickness = 1.dp)
    }
}
