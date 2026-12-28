// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.chat

import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.junit4.v2.createComposeRule
import androidx.compose.ui.test.onNodeWithTag
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.min.android.R
import org.min.android.ui.nearby.Presence
import org.min.android.ui.theme.MinTheme
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.annotation.Config

/** TASK-909: a chat with no pair secret says so and leads to the exchange. */
@RunWith(RobolectricTestRunner::class)
class NoPairNoteTest {

    @get:Rule
    val compose = createComposeRule()

    private val app = RuntimeEnvironment.getApplication()

    private fun tapped(): String {
        var opened = 0
        compose.setContent { MinTheme { NoPairNote("Bob") { opened++ } } }
        val text = app.getString(R.string.chat_no_pair_note, "Bob")
        compose.onNodeWithText(text, substring = true, useUnmergedTree = true).assertIsDisplayed()
        compose.onNodeWithTag("chat:${ChatElement.NO_PAIR.name}").performClick()
        assertEquals("the tap opens the exchange", 1, opened)
        return text
    }

    @Test
    fun the_note_names_the_contact_and_leads_to_the_exchange() {
        assertTrue(tapped().contains("Bob"))
    }

    @Test
    @Config(qualifiers = "ru")
    fun the_note_is_shown_in_russian() {
        assertTrue(tapped().contains("визитками"))
    }

    @Test
    fun only_a_silent_peer_without_a_pair_needs_an_exchange() {
        assertTrue(needsExchange(hasPair = false, Presence.Away(0L)))
        assertFalse("a pair", needsExchange(hasPair = true, Presence.Away(0L)))
        assertFalse("heard all the same", needsExchange(hasPair = false, Presence.Far))
        assertFalse("not read", needsExchange(hasPair = null, Presence.Away(0L)))
    }
}
