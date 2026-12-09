// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.chats

import androidx.annotation.StringRes
import org.min.android.R
import org.min.android.service.PendingGroupInvite
import org.min.android.service.PendingRosterInvite

/**
 * TASK-455: groups and channels are paused (decision 2026-10-22), so
 * every entry to them in the chat list is hidden, not removed: the "Group" and
 * "Channel" rows of "+" ([NewConversationSheet]), the "Groups" and "Channels"
 * folder tabs ([chatFolders]) and their mention in the empty-list text
 * ([chatsEmptyText]). Groups and channels a user already has stay in "All".
 * TASK-455 AC#3: also the invitations that come over the network — a
 * group's held Welcome ([shownGroupInvites]) and a channel owner's pushed
 * invite ([shownRosterInvite]); the core keeps them, only the showing stops.
 * Bringing it all back is this line (the list: TASK-465).
 */
internal const val GROUPS_AND_CHANNELS_SHOWN = false

/** The empty chat list's text: it names groups and channels only when they are shown. */
@StringRes
internal fun chatsEmptyText(groupsAndChannels: Boolean = GROUPS_AND_CHANNELS_SHOWN): Int =
    if (groupsAndChannels) R.string.chats_empty_title_all else R.string.chats_empty_title_direct

/** The held group invitations and the count of turned-away ones the chat list shows. */
internal data class ShownGroupInvites(val pending: List<PendingGroupInvite>, val refused: Long)

/** The held group invitations the chat list shows: none while groups are hidden. */
internal fun shownGroupInvites(
    pending: List<PendingGroupInvite>,
    refused: Long,
    groupsAndChannels: Boolean = GROUPS_AND_CHANNELS_SHOWN,
): ShownGroupInvites =
    if (groupsAndChannels) ShownGroupInvites(pending, refused) else ShownGroupInvites(emptyList(), 0L)

/** The pushed channel invite to prompt for: none while channels are hidden. */
internal fun shownRosterInvite(
    pending: List<PendingRosterInvite>,
    groupsAndChannels: Boolean = GROUPS_AND_CHANNELS_SHOWN,
): PendingRosterInvite? = if (groupsAndChannels) pending.firstOrNull() else null
