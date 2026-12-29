// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.chat

import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.junit4.v2.createComposeRule
import androidx.compose.ui.test.onNodeWithText
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.min.android.R
import org.min.android.ui.theme.MinTheme
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.annotation.Config

/**
 * TASK-595: the chat says why a new link is needed and what to do, naming
 * the contact, in English and in Russian.
 */
@RunWith(RobolectricTestRunner::class)
class CardTakenNoteTest {

    @get:Rule
    val compose = createComposeRule()

    private val app = RuntimeEnvironment.getApplication()

    private fun shown(): String {
        compose.setContent { MinTheme { CardTakenNote("Bob") } }
        val text = app.getString(R.string.chat_card_taken_note, "Bob")
        compose.onNodeWithText(text).assertIsDisplayed()
        assertTrue(text, "Bob" in text)
        return text
    }

    @Test
    fun theNoteNamesTheContactAndTheWayOut() {
        assertTrue(shown().contains("new card"))
    }

    @Test
    @Config(qualifiers = "ru")
    fun theNoteIsShownInRussian() {
        assertTrue(shown().contains("новую визитку"))
    }
}
