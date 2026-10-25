// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.chats

import androidx.annotation.StringRes
import org.min.android.R

/**
 * TASK-455: groups and channels are paused (decision 2026-10-22), so
 * every entry to them in the chat list is hidden, not removed: the "Group" and
 * "Channel" rows of "+" ([NewConversationSheet]), the "Groups" and "Channels"
 * folder tabs ([chatFolders]) and their mention in the empty-list text
 * ([chatsEmptyText]). Groups and channels a user already has stay in "All".
 * Bringing it all back is this line.
 */
internal const val GROUPS_AND_CHANNELS_SHOWN = false

/** The empty chat list's text: it names groups and channels only when they are shown. */
@StringRes
internal fun chatsEmptyText(groupsAndChannels: Boolean = GROUPS_AND_CHANNELS_SHOWN): Int =
    if (groupsAndChannels) R.string.chats_empty else R.string.chats_empty_direct
