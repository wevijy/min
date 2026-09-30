// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.chat

import androidx.compose.ui.test.assertCountEquals
import androidx.compose.ui.test.junit4.v2.createComposeRule
import androidx.compose.ui.test.onAllNodesWithContentDescription
import androidx.compose.ui.test.onAllNodesWithText
import androidx.compose.ui.test.onNodeWithContentDescription
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.min.android.R
import org.min.android.ui.theme.MinTheme
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment

/**
 * TASK-190: the warning sign on a message from an unverified sender had no
 * label, so TalkBack read "warning sign" with nothing about what it warns of.
 */
@RunWith(RobolectricTestRunner::class)
class UnverifiedMarkLabelTest {

    @get:Rule
    val compose = createComposeRule()

    private val label = RuntimeEnvironment.getApplication().getString(R.string.chat_unverified)

    @Test
    fun unverified_mark_is_named() {
        compose.setContent {
            MinTheme { Bubble(ChatMsg("1", mine = false, text = "Привет", timeMs = 0L, verified = false)) }
        }
        compose.onNodeWithContentDescription(label, useUnmergedTree = true).assertExists()
        compose.onAllNodesWithText("⚠", useUnmergedTree = true).assertCountEquals(0)
    }

    @Test
    fun verified_message_has_no_mark() {
        compose.setContent {
            MinTheme { Bubble(ChatMsg("1", mine = false, text = "Привет", timeMs = 0L, verified = true)) }
        }
        compose.onAllNodesWithContentDescription(label, useUnmergedTree = true).assertCountEquals(0)
    }
}
