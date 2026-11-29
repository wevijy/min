// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.components

import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.LazyListState
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.lazy.rememberLazyListState
import androidx.compose.material3.Text
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.test.junit4.v2.createComposeRule
import androidx.compose.ui.unit.dp
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner

/**
 * TASK-573: with the chat scrolled up into the history, a tap on the input
 * opened the keyboard and threw the list to the newest message. The
 * keyboard's height comes off the bottom of the list (the root pads with
 * the IME inset, as here); the message the reader had at the bottom of the
 * screen stays there, and the list goes to the newest only from the newest.
 */
@RunWith(RobolectricTestRunner::class)
class FollowKeyboardTest {

    @get:Rule
    val compose = createComposeRule()

    private val count = 100
    private val keyboardDp = 300

    private fun scene(imePx: () -> Int, state: (LazyListState) -> Unit) {
        compose.setContent {
            val list = rememberLazyListState()
            state(list)
            val density = LocalDensity.current
            Box(Modifier.height(800.dp).padding(bottom = with(density) { imePx().toDp() })) {
                LazyColumn(state = list) {
                    items((0 until count).toList()) { i -> Text("m$i", Modifier.fillMaxWidth().height(50.dp)) }
                }
            }
            FollowKeyboard(list, imePx)
        }
    }

    private fun lastVisible(list: LazyListState): Int = list.layoutInfo.visibleItemsInfo.last().index

    @Test
    fun opening_the_keyboard_keeps_the_message_in_view() {
        var ime by mutableIntStateOf(0)
        lateinit var list: LazyListState
        scene({ ime }) { list = it }
        compose.waitForIdle()
        runBlocking { list.scrollToItem(30) }
        compose.waitForIdle()
        val before = lastVisible(list)
        assertTrue("control: scrolled up, the newest is off screen", before < count - 1)

        ime = with(compose.density) { keyboardDp.dp.roundToPx() }
        compose.waitForIdle()
        assertEquals("the message at the bottom stays at the bottom", before, lastVisible(list))
    }

    @Test
    fun opening_the_keyboard_at_the_newest_keeps_the_newest() {
        var ime by mutableIntStateOf(0)
        lateinit var list: LazyListState
        scene({ ime }) { list = it }
        compose.waitForIdle()
        runBlocking { list.scrollToItem(count - 1) }
        compose.waitForIdle()
        assertEquals("control: at the newest", count - 1, lastVisible(list))

        ime = with(compose.density) { keyboardDp.dp.roundToPx() }
        compose.waitForIdle()
        assertEquals(count - 1, lastVisible(list))
    }
}
