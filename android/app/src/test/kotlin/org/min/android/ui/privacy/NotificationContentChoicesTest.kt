// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.privacy

import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.SemanticsProperties
import androidx.compose.ui.test.SemanticsMatcher
import androidx.compose.ui.test.assertCountEquals
import androidx.compose.ui.test.assertIsNotSelected
import androidx.compose.ui.test.assertIsSelected
import androidx.compose.ui.test.junit4.v2.createComposeRule
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import org.junit.Assert.assertEquals
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.min.android.service.NotificationContent
import org.min.android.ui.settings.NotificationContentChoices
import org.min.android.ui.theme.MinTheme
import org.robolectric.RobolectricTestRunner

/**
 * TASK-428: what a notification shows — "Nothing" chosen by default.
 * TASK-674: two radios on the Notifications page; "Name and text" is gone.
 */
@RunWith(RobolectricTestRunner::class)
class NotificationContentChoicesTest {

    @get:Rule
    val compose = createComposeRule()

    private val isRadio = SemanticsMatcher.expectValue(SemanticsProperties.Role, Role.RadioButton)

    @Test
    fun two_radios_and_a_tap_chooses() {
        var chosen = NotificationContent.NOTHING
        compose.setContent {
            MinTheme {
                var level by remember { mutableStateOf(NotificationContent.NOTHING) }
                NotificationContentChoices(selected = level, lockOn = false) { level = it; chosen = it }
            }
        }
        compose.onAllNodes(isRadio).assertCountEquals(2)
        compose.onNodeWithText("No name").assertIsSelected()
        compose.onNodeWithText("Sender's name").assertIsNotSelected().performClick()
        compose.onNodeWithText("Sender's name").assertIsSelected()
        compose.onNodeWithText("No name").assertIsNotSelected()
        assertEquals(NotificationContent.NAME, chosen)
    }

    @Test
    fun the_lock_note_shows_only_with_the_lock_on() {
        val note = "The app lock is on: notifications show no name, whatever is chosen."
        var lockOn by mutableStateOf(false)
        compose.setContent {
            MinTheme { NotificationContentChoices(selected = NotificationContent.NAME, lockOn = lockOn) {} }
        }
        compose.onAllNodes(SemanticsMatcher("note") { node ->
            node.config.getOrElse(SemanticsProperties.Text) { emptyList() }.any { it.text == note }
        }).assertCountEquals(0)
        lockOn = true
        compose.onNodeWithText(note).assertExists()
    }
}
