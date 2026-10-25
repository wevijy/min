// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.chats

import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.ui.test.assertCountEquals
import androidx.compose.ui.test.junit4.v2.createComposeRule
import androidx.compose.ui.test.onAllNodesWithText
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.min.android.R
import org.min.android.service.PendingGroupInvite
import org.min.android.service.PendingRosterInvite
import org.min.android.ui.theme.MinTheme
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import uniffi.min_ffi.FfiRosterPolicy

/**
 * TASK-455 AC#3: invitations that came over the network — a group's
 * Welcome held for an answer, the count of turned-away ones, and a channel
 * owner's pushed invite — are hidden while groups and channels are
 * ([GROUPS_AND_CHANNELS_SHOWN] off). The core still holds them; only the
 * showing stops. Each `..._when_shown` test is the counterfactual arm.
 */
@RunWith(RobolectricTestRunner::class)
class NetworkGroupInvitesHiddenTest {

    @get:Rule
    val compose = createComposeRule()

    private fun str(id: Int) = RuntimeEnvironment.getApplication().getString(id)

    private val pending = listOf(
        PendingGroupInvite(
            senderHex = "aa11bb22cc33dd44",
            groupIdHex = "ee55",
            ownerDestHex = "ff66",
            ownerUnverified = false,
            superseded = 0u,
        ),
    )

    private val roster = PendingRosterInvite("ab12", "Район", FfiRosterPolicy.GROUP, byteArrayOf(1))

    private fun render(invites: ShownGroupInvites) {
        compose.setContent {
            MinTheme { LazyColumn { groupInviteItems(invites, onAnswer = { _, _ -> }, onClearRefused = {}) } }
        }
    }

    @Test
    fun network_group_invites_are_hidden_by_default() {
        render(shownGroupInvites(pending, refused = 3L))
        compose.onAllNodesWithText(str(R.string.group_invite_offered_accept)).assertCountEquals(0)
        compose.onAllNodesWithText(str(R.string.group_invites_refused_clear)).assertCountEquals(0)
    }

    @Test
    fun network_group_invites_show_when_shown() {
        render(shownGroupInvites(pending, refused = 3L, groupsAndChannels = true))
        compose.onAllNodesWithText(str(R.string.group_invite_offered_accept)).assertCountEquals(1)
        compose.onAllNodesWithText(str(R.string.group_invites_refused_clear)).assertCountEquals(1)
    }

    @Test
    fun a_hidden_invite_alone_leaves_the_empty_state() {
        // Otherwise an empty feed with one held invitation draws a blank list
        // instead of the empty-list text.
        val hidden = shownGroupInvites(pending, refused = 3L)
        assertFalse(chatListHasRows(0, hidden.pending.size, hidden.refused))
        val shown = shownGroupInvites(pending, refused = 3L, groupsAndChannels = true)
        assertTrue(chatListHasRows(0, shown.pending.size, shown.refused))
    }

    @Test
    fun a_pushed_channel_invite_is_not_prompted_by_default() {
        assertNull(shownRosterInvite(listOf(roster)))
        assertEquals(roster, shownRosterInvite(listOf(roster), groupsAndChannels = true))
    }
}
