// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.chats

import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/** TASK-190: group invitations are visible even when the feed is empty. */
class ChatListRowsTest {

    @Test
    fun an_empty_feed_with_a_pending_invite_shows_the_list() {
        assertTrue(chatListHasRows(feedSize = 0, pendingInvites = 1, refusedInvites = 0L))
    }

    @Test
    fun an_empty_feed_with_refused_invites_shows_the_list() {
        assertTrue(chatListHasRows(feedSize = 0, pendingInvites = 0, refusedInvites = 3L))
    }

    @Test
    fun nothing_at_all_shows_the_empty_state() {
        assertFalse(chatListHasRows(feedSize = 0, pendingInvites = 0, refusedInvites = 0L))
    }
}
