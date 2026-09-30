// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.components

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
import androidx.compose.ui.test.performScrollToIndex
import androidx.compose.ui.unit.dp
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner

/**
 * TASK-190: a chat list follows new messages only when the reader is at the
 * newest one or sent the message; a reader in the history stays there.
 */
@RunWith(RobolectricTestRunner::class)
class FollowNewestTest {

    @get:Rule
    val compose = createComposeRule()

    private data class Entry(val id: Int, val mine: Boolean)

    private val entries = mutableStateListOf<Entry>().apply {
        repeat(START) { add(Entry(it, mine = false)) }
    }
    private val state = LazyListState()

    private fun show() {
        compose.setContent {
            FollowNewest(
                listState = state,
                count = entries.size,
                lastKey = entries.lastOrNull()?.id,
                lastIsMine = entries.lastOrNull()?.mine == true,
                followKeyboard = false,
            )
            LazyColumn(state = state, modifier = Modifier.height(300.dp)) {
                items(entries, key = { it.id }) {
                    Box(Modifier.fillMaxWidth().height(50.dp))
                }
            }
        }
        compose.waitForIdle()
    }

    private fun lastVisible() = state.layoutInfo.visibleItemsInfo.last().index

    private fun arrive(mine: Boolean) {
        compose.runOnIdle { entries += Entry(entries.size, mine) }
        compose.waitForIdle()
    }

    private fun readHistory() {
        compose.onNode(hasScrollAction()).performScrollToIndex(0)
        compose.waitForIdle()
        assertEquals("premise: the reader is at the top", 0, state.firstVisibleItemIndex)
    }

    @Test
    fun first_fill_opens_at_the_newest() {
        show()
        assertEquals(START - 1, lastVisible())
    }

    @Test
    fun incoming_at_the_newest_is_followed() {
        show()
        arrive(mine = false)
        assertEquals(START, lastVisible())
    }

    @Test
    fun incoming_while_reading_history_does_not_move_the_list() {
        show()
        readHistory()
        arrive(mine = false)
        assertEquals("pulled out of the history", 0, state.firstVisibleItemIndex)
        assertTrue(lastVisible() < START - 1)
    }

    @Test
    fun own_send_from_history_goes_to_the_newest() {
        show()
        readHistory()
        arrive(mine = true)
        assertEquals(START, lastVisible())
    }

    private companion object {
        const val START = 40
    }
}
