// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.groups

import androidx.compose.ui.test.assertHasClickAction
import androidx.compose.ui.test.assertHasNoClickAction
import androidx.compose.ui.test.junit4.v2.createComposeRule
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import org.junit.Assert.assertEquals
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.min.android.R
import org.min.android.service.GroupMsg
import org.min.android.ui.theme.MinTheme
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment

/** TASK-190: a failed group send is visible and can be sent again. */
@RunWith(RobolectricTestRunner::class)
class GroupBubbleTest {

    @get:Rule
    val compose = createComposeRule()

    private val notSent = RuntimeEnvironment.getApplication().getString(R.string.group_msg_not_sent)

    private fun msg(failed: Boolean) =
        GroupMsg(id = "g1", mine = true, senderHex = "me", text = "hello", timeMs = 0L, failed = failed)

    @Test
    fun failed_message_says_so_and_retries_on_tap() {
        var retries = 0
        compose.setContent {
            MinTheme { GroupBubble(msg = msg(failed = true), nameFor = { null }, onRetry = { retries++ }) }
        }
        compose.onNodeWithText(notSent).assertExists()
        compose.onNodeWithText("hello").assertHasClickAction().performClick()
        assertEquals(1, retries)
    }

    @Test
    fun sent_message_has_no_failure_line_and_no_action() {
        compose.setContent {
            MinTheme { GroupBubble(msg = msg(failed = false), nameFor = { null }, onRetry = {}) }
        }
        compose.onNodeWithText(notSent).assertDoesNotExist()
        compose.onNodeWithText("hello").assertHasNoClickAction()
    }

    /** TASK-317: an author the core cannot name yet is "a group member", not a carrier. */
    @Test
    fun an_unnamed_author_is_a_group_member() {
        val unknown = RuntimeEnvironment.getApplication().getString(R.string.group_author_unknown)
        val theirs = GroupMsg(id = "g2", mine = false, senderHex = null, text = "hi", timeMs = 0L)
        compose.setContent {
            MinTheme { GroupBubble(msg = theirs, nameFor = { "carrier" }, onRetry = {}) }
        }
        compose.onNodeWithText(unknown).assertExists()
        compose.onNodeWithText("carrier").assertDoesNotExist()
    }
}
