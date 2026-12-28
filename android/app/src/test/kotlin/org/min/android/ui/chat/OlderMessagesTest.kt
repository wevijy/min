// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.chat

import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.LazyListState
import androidx.compose.foundation.lazy.items
import androidx.compose.runtime.mutableStateListOf
import androidx.compose.ui.Modifier
import androidx.compose.ui.test.hasScrollAction
import androidx.compose.ui.test.junit4.v2.createComposeRule
import androidx.compose.ui.test.performTouchInput
import androidx.compose.ui.test.swipeDown
import androidx.compose.ui.unit.dp
import kotlinx.coroutines.test.runTest
import org.junit.Assert.assertEquals
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.min.android.ui.components.FollowNewest
import org.robolectric.RobolectricTestRunner

/** TASK-537: a chat holds its last messages; older ones come as the reader scrolls up. */
@RunWith(RobolectricTestRunner::class)
class OlderMessagesTest {

    @get:Rule
    val compose = createComposeRule()

    /** Message numbers, oldest first; the chat starts at 0. */
    private val feed = mutableStateListOf<Int>().apply { addAll(TOTAL - PAGE until TOTAL) }
    private val state = LazyListState()
    private var asked = 0

    private fun show() {
        compose.setContent {
            FollowNewest(state, feed.size, feed.last(), lastIsMine = false, followKeyboard = false)
            LoadOlderOnScroll(state, feed.first().toString()) {
                asked++
                val first = feed.first()
                feed.addAll(0, (maxOf(0, first - PAGE) until first).toList())
            }
            LazyColumn(state = state, modifier = Modifier.height(300.dp)) {
                items(feed, key = { it }) { Box(Modifier.fillMaxWidth().height(50.dp)) }
            }
        }
        compose.waitForIdle()
    }

    private fun scrollUp() {
        compose.onNode(hasScrollAction()).performTouchInput { swipeDown() }
        compose.waitForIdle()
    }

    @Test
    fun opening_a_chat_reads_nothing_older() {
        show()
        assertEquals(TOTAL - 1, feed[state.layoutInfo.visibleItemsInfo.last().index])
        assertEquals(0, asked)
    }

    @Test
    fun scrolling_up_reaches_the_first_message_and_stops_asking() {
        show()
        var swipes = 0
        while (state.canScrollBackward && swipes++ < 500) scrollUp()
        assertEquals("the first message is on screen", 0, feed[state.firstVisibleItemIndex])
        assertEquals("nothing missing, nothing twice", (0 until TOTAL).toList(), feed.toList())
        // Every page once, and once more to learn that the chat starts here.
        assertEquals(TOTAL / PAGE, asked)
        scrollUp()
        assertEquals(TOTAL / PAGE, asked)
    }

    private fun msg(n: Int) =
        ChatMsg(id = "m$n", mine = false, text = "$n", timeMs = n.toLong(), lxmfTimestampF64 = n.toDouble())

    @Test
    fun a_quoted_message_not_loaded_yet_is_read_back_to() = runTest {
        var held = (6..8).map(::msg)
        val load = suspend {
            val first = held.first().timeMs.toInt()
            if (first > 0) held = (first - 3 until first).map(::msg) + held
            first > 0
        }
        assertEquals("message 1, after two loads", 1, reachReplyTarget(ReplyTarget(1.0, false), { held }, load))
        assertEquals(9, held.size)
        assertEquals("not in this chat", -1, reachReplyTarget(ReplyTarget(99.0, false), { held }, load))
    }

    private companion object {
        const val PAGE = 40
        const val TOTAL = 160
    }
}
