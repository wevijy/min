// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.chat

import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.snapshots.Snapshot
import androidx.compose.ui.test.junit4.v2.createComposeRule
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.min.android.ui.theme.MinMotion
import org.robolectric.RobolectricTestRunner

/**
 * TASK-658: an incoming message that joins an open chat arrives in motion
 * and settles within the enter duration; the history the chat opened with
 * never moves. The emulator has no second node to send one, so the incoming
 * path is pinned here.
 */
@RunWith(RobolectricTestRunner::class)
class FeedArrivalsTest {

    @get:Rule
    val compose = createComposeRule()

    private fun msg(id: String, mine: Boolean) = ChatMsg(id, mine = mine, text = id, timeMs = 0L)

    @Test
    fun an_incoming_message_arrives_in_motion_and_settles() {
        val feed = mutableStateOf(listOf(msg("a", mine = true), msg("b", mine = false)))
        lateinit var arrivals: FeedArrivals
        compose.mainClock.autoAdvance = false
        compose.setContent { arrivals = rememberFeedArrivals(feed.value) }
        compose.mainClock.advanceTimeByFrame()
        assertEquals("the opening history stays still", 1f, arrivals.progressOf("a"))

        compose.runOnUiThread {
            feed.value = feed.value + msg("c", mine = false)
            Snapshot.sendApplyNotifications()
        }
        compose.mainClock.advanceTimeByFrame()
        compose.mainClock.advanceTimeByFrame()
        compose.mainClock.advanceTimeBy(MinMotion.ENTER_MS / 2L)
        val mid = arrivals.progressOf("c")
        assertTrue("half way through the enter spec the new message is in motion: $mid", mid > 0f && mid < 1f)
        assertEquals("the others do not move", 1f, arrivals.progressOf("b"))

        compose.mainClock.advanceTimeBy(MinMotion.ENTER_MS.toLong())
        assertEquals("settled after the enter spec", 1f, arrivals.progressOf("c"))
    }
}
