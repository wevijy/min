// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.chat

import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.junit4.v2.createComposeRule
import androidx.compose.ui.test.onAllNodesWithTag
import androidx.compose.ui.test.onNodeWithTag
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.min.android.R
import org.min.android.di.AppContainer
import org.min.android.ui.theme.MinTheme
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.annotation.Config
import uniffi.min_ffi.NodeEvent
import uniffi.min_ffi.NodeEventMore

/** TASK-871: the chat says that the two phones' clocks differ, and by how much. */
@RunWith(RobolectricTestRunner::class)
class ClockOffNoteTest {

    @get:Rule
    val compose = createComposeRule()

    private val app = RuntimeEnvironment.getApplication()
    private val peer = "ab".repeat(24)
    private val tag = "chat:${ChatElement.CLOCK_OFF.name}"

    @After
    fun forget() = AppContainer.peerClocks.reset()

    private fun hear(off: Long) {
        AppContainer.peerClocks.onEvent(NodeEvent.More(NodeEventMore.ContactClock(peer, off)))
        compose.waitForIdle()
    }

    private fun shown() = compose.onAllNodesWithTag(tag).fetchSemanticsNodes().size

    @Test
    fun the_note_comes_and_goes_with_the_difference() {
        compose.setContent { MinTheme { ClockOffNote(peer.uppercase(), "Bob") } }
        assertEquals("clocks agree", 0, shown())
        hear(-5 * 3600L)
        val text = app.getString(R.string.chat_clock_off_note, "Bob", app.getString(R.string.data_hours, 5))
        compose.onNodeWithText(text).assertIsDisplayed()
        hear(0)
        assertEquals("put right", 0, shown())
    }

    @Test
    @Config(qualifiers = "ru")
    fun a_tap_on_the_russian_note_opens_the_date() {
        var opened = 0
        compose.setContent { MinTheme { ClockOffNote(3 * 86_400L, "Bob") { opened++ } } }
        val text = app.getString(R.string.chat_clock_off_note, "Bob", app.getString(R.string.data_days, 3))
        compose.onNodeWithText(text).assertIsDisplayed()
        assertTrue(text, "Проверьте дату и время" in text)
        compose.onNodeWithTag(tag).performClick()
        assertEquals(1, opened)
    }
}
