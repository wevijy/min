// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.chat

import androidx.compose.ui.test.junit4.createComposeRule
import androidx.compose.ui.test.onNodeWithText
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.min.android.R
import org.min.android.ui.nearby.Presence
import org.min.android.ui.theme.MinTheme
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment

/** TASK-925: the empty chat promises only what this phone can do. */
@RunWith(RobolectricTestRunner::class)
class EmptyChatHintTest {

    @get:Rule
    val compose = createComposeRule()
    private val app = RuntimeEnvironment.getApplication()

    private fun show(hasNode: Boolean) = compose.setContent {
        MinTheme { EmptyChatHint(Presence.Away(0L), "Bob", hasNode) }
    }

    @Test
    fun without_a_node_the_message_waits_for_a_meeting() {
        show(hasNode = false)
        compose.onNodeWithText(app.getString(R.string.chat_empty_away_no_node, "Bob")).assertExists()
    }

    @Test
    fun with_a_node_it_waits_for_the_peer() {
        show(hasNode = true)
        compose.onNodeWithText(app.getString(R.string.chat_empty_away, "Bob")).assertExists()
    }
}
