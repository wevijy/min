// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.chat

import androidx.compose.ui.test.assertCountEquals
import androidx.compose.ui.test.junit4.v2.createComposeRule
import androidx.compose.ui.test.onAllNodesWithText
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import org.junit.Assert.assertEquals
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.min.android.R
import org.min.android.ui.theme.MinTheme
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment

/**
 * TASK-433: the bubble draws the quote it is given: the target's text,
 * clickable to scroll to it, or "deleted or unavailable" in place of the
 * text the sender quoted.
 */
@RunWith(RobolectricTestRunner::class)
class BubbleReplyQuoteTest {

    @get:Rule
    val compose = createComposeRule()

    private val reply = ChatMsg(
        id = "r",
        mine = false,
        text = "what code?",
        timeMs = 0L,
        replyQuote = "SENDER-SNIPPET",
        replyTo = ReplyTarget(10.0, mine = true),
    )

    @Test
    fun a_gone_target_is_said_so_and_the_senders_text_is_not_shown() {
        compose.setContent { MinTheme { Bubble(reply, quote = QuoteView.Gone, onReply = {}) } }
        val gone = RuntimeEnvironment.getApplication().getString(R.string.chat_reply_target_gone)
        compose.onNodeWithText(gone, useUnmergedTree = true).assertExists()
        compose.onAllNodesWithText("SENDER-SNIPPET", useUnmergedTree = true).assertCountEquals(0)
    }

    @Test
    fun a_tap_on_the_quote_scrolls_to_the_target() {
        var taps = 0
        compose.setContent {
            MinTheme {
                Bubble(
                    reply,
                    quote = QuoteView.Text("the code is 0412"),
                    onQuoteClick = { taps++ },
                    onReply = {},
                )
            }
        }
        compose.onNodeWithText("the code is 0412", useUnmergedTree = true).performClick()
        compose.waitForIdle()
        assertEquals(1, taps)
        compose.onAllNodesWithText("SENDER-SNIPPET", useUnmergedTree = true).assertCountEquals(0)
    }
}
