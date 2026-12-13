// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.chat

import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.LazyListState
import androidx.compose.foundation.lazy.items
import androidx.compose.material3.Text
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.MotionDurationScale
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.junit4.v2.createComposeRule
import androidx.compose.ui.test.onAllNodesWithText
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.compose.ui.unit.dp
import kotlinx.coroutines.launch
import kotlinx.coroutines.plus
import kotlinx.coroutines.test.runTest
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.min.android.service.MsgSearchResult
import org.min.android.ui.components.SearchState
import org.min.android.ui.theme.MinMotion
import org.min.android.ui.theme.MinTheme
import org.robolectric.RobolectricTestRunner

/**
 * TASK-668: a tap on a search result used to do nothing — the match was only
 * read in its row. Now it brings the message into the feed, reading the
 * older history first when the loaded part of the chat does not hold it, and
 * lights it for a moment, as Telegram does.
 */
@RunWith(RobolectricTestRunner::class)
class ChatSearchJumpTest {

    @get:Rule
    val compose = createComposeRule()

    private val all = (0 until TOTAL).map {
        ChatMsg(
            id = "m$it",
            mine = it % 2 == 0,
            text = "message $it",
            timeMs = 1_000L * it,
            lxmfTimestampF64 = it + 0.5,
        )
    }

    private fun hitOf(m: ChatMsg) = MsgSearchResult(
        peerHashHex = "aa",
        peerName = "",
        mine = m.mine,
        text = m.text,
        timeMs = m.timeMs,
        lxmfTimestampF64 = m.lxmfTimestampF64,
    )

    @Test
    fun a_search_hit_scrolls_to_its_message_and_highlights_it() {
        // The chat holds its newest 100 messages; the hit is far older.
        var feed by mutableStateOf(all.takeLast(LOADED))
        val target = all[OLD]
        val loads = mutableListOf<Long>()
        val list = LazyListState()
        lateinit var highlight: FeedHighlight
        compose.mainClock.autoAdvance = false
        compose.setContent {
            MinTheme {
                highlight = rememberFeedHighlight()
                val scope = rememberCoroutineScope()
                Column {
                    ChatSearchResults(
                        search = SearchState(listOf(hitOf(target)), pending = false),
                        todayStr = "today",
                        yesterdayStr = "yesterday",
                        onHit = { hit ->
                            scope.launch {
                                jumpToHit(hit, { feed }, { from ->
                                    loads += from
                                    feed = all.filter { it.timeMs >= from }
                                }, list, highlight)
                            }
                        },
                        modifier = Modifier.height(120.dp),
                    )
                    LazyColumn(state = list, modifier = Modifier.height(400.dp)) {
                        items(feed, key = { it.id }) { m ->
                            Text(m.text, Modifier.highlighted(highlight, m.id, Color.Yellow))
                        }
                    }
                }
            }
        }
        compose.mainClock.advanceTimeByFrame()
        compose.onNodeWithText(target.text, substring = true).performClick()
        var frames = 0
        while (highlight.litId == null && frames < MAX_FRAMES) {
            compose.mainClock.advanceTimeByFrame()
            frames++
        }
        assertEquals("the older history was read back to the hit", listOf(target.timeMs), loads)
        assertEquals("the hit's message is lit", target.id, highlight.litId)
        compose.mainClock.advanceTimeBy(MinMotion.ENTER_MS.toLong())
        compose.onNodeWithText(target.text, useUnmergedTree = true).assertIsDisplayed()
        assertTrue("lit after the jump", highlight.levelOf(target.id) > 0f)
        // It fades by itself.
        compose.mainClock.advanceTimeBy(SETTLE_MS)
        assertNull("the light went out", highlight.litId)
        assertEquals(0f, highlight.levelOf(target.id))
    }

    /**
     * TASK-719 (design audit №5): a hit the chat no longer holds (deleted
     * since; the older history brings nothing) took the screen back to the
     * feed where it was, as if the tap had done nothing. Now the screen goes
     * back to the results and says so.
     */
    @Test
    fun design_audit_p1_a_missed_hit_goes_back_and_says_so() = runTest {
        val gone = hitOf(all[OLD])
        val feed = all.takeLast(LOADED)
        val highlight = FeedHighlight(backgroundScope)
        var missed = 0
        var said = 0
        openHit(
            jump = { jumpToHit(gone, { feed }, { }, LazyListState(), highlight) },
            onMissed = { missed++ },
            say = { said++ },
        )
        assertEquals("back to the results", 1, missed)
        assertEquals("and said", 1, said)

        // Control: a jump that found its message leaves the feed and says nothing.
        openHit(jump = { true }, onMissed = { missed++ }, say = { said++ })
        assertEquals(1, missed)
        assertEquals(1, said)
    }

    @Test
    fun a_hit_in_the_loaded_part_is_reached_without_reading_history() {
        val feed = all.takeLast(LOADED)
        val target = feed[10]
        val loads = mutableListOf<Long>()
        val list = LazyListState()
        lateinit var highlight: FeedHighlight
        compose.setContent {
            MinTheme {
                highlight = rememberFeedHighlight()
                val scope = rememberCoroutineScope()
                Column {
                    ChatSearchResults(
                        search = SearchState(listOf(hitOf(target)), pending = false),
                        todayStr = "today",
                        yesterdayStr = "yesterday",
                        onHit = { hit -> scope.launch { jumpToHit(hit, { feed }, { loads += it }, list, highlight) } },
                        modifier = Modifier.height(120.dp),
                    )
                    LazyColumn(state = list, modifier = Modifier.height(400.dp)) {
                        items(feed, key = { it.id }) { m -> Text(m.text) }
                    }
                }
            }
        }
        // The result row comes first; the feed holds the same words.
        compose.onAllNodesWithText(target.text, substring = true)[0].performClick()
        compose.waitForIdle()
        assertTrue("no history read", loads.isEmpty())
        compose.onNodeWithText(target.text, useUnmergedTree = true).assertIsDisplayed()
    }

    /** AC#2: with animations removed the flash takes no time and ends dark. */
    @Test
    fun a_highlight_with_animations_off_does_not_stay_lit() {
        lateinit var highlight: FeedHighlight
        compose.mainClock.autoAdvance = false
        compose.setContent {
            val scope = rememberCoroutineScope()
            highlight = remember { FeedHighlight(scope + NoMotion) }
        }
        compose.mainClock.advanceTimeByFrame()
        compose.runOnUiThread { highlight.flash("x") }
        assertEquals("x", highlight.litId)
        repeat(3) { compose.mainClock.advanceTimeByFrame() }
        assertNull("not stuck lit", highlight.litId)
        assertEquals(0f, highlight.levelOf("x"))
    }

    /** A note has no wire stamp: it is found by side, time and text. */
    @Test
    fun a_note_hit_is_found_by_its_time_and_text() {
        val notes = listOf(
            ChatMsg("n1", mine = true, text = "milk", timeMs = 10_000),
            ChatMsg("n2", mine = true, text = "bread", timeMs = 20_003),
        )
        val hit = MsgSearchResult("aa", "", mine = true, text = "bread", timeMs = 20_000, lxmfTimestampF64 = null)
        assertEquals(1, indexOfHit(notes, hit))
        assertEquals(-1, indexOfHit(notes, hit.copy(text = "eggs")))
    }

    private object NoMotion : MotionDurationScale {
        override val scaleFactor: Float = 0f
    }

    private companion object {
        const val TOTAL = 300
        const val LOADED = 100
        const val OLD = 50
        const val MAX_FRAMES = 60
        const val SETTLE_MS = 3_000L
    }
}
