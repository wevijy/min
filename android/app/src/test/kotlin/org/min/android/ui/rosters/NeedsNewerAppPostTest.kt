// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.rosters

import androidx.compose.ui.test.assertCountEquals
import androidx.compose.ui.test.junit4.v2.createComposeRule
import androidx.compose.ui.test.onAllNodesWithText
import org.junit.Assert.assertEquals
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.min.android.R
import org.min.android.service.ChannelPost
import org.min.android.service.channelPostLine
import org.min.android.ui.theme.MinTheme
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment

/**
 * TASK-700 (2): a channel post this version cannot show keeps its channel
 * (`min:channel` survives the emptying, TASK-686) and came into the feed as
 * an empty card. It says "needs a newer version of Min" now, in the feed and
 * on the channel's chat-list line. Control: a post with text shows its text
 * and no stub. Our own post is never empty: the composer sends no blank one.
 */
@RunWith(RobolectricTestRunner::class)
class NeedsNewerAppPostTest {

    @get:Rule
    val compose = createComposeRule()

    private val stub = RuntimeEnvironment.getApplication().getString(R.string.chat_msg_needs_newer_app)

    private fun post(content: String) = ChannelPost(
        id = "cp-1",
        rosterIdHex = "00".repeat(16),
        sourceHashHex = "ab".repeat(16),
        timestampUnix = 1.0,
        content = content,
        timeMs = 1_000L,
    )

    @Test
    fun a_not_understood_channel_post_shows_the_stub() {
        compose.setContent { MinTheme { PostBubble(post(""), mine = false, authorLabel = null) } }
        compose.onAllNodesWithText(stub, useUnmergedTree = true).assertCountEquals(1)
    }

    @Test
    fun a_channel_post_with_text_has_no_stub() {
        compose.setContent { MinTheme { PostBubble(post("hello"), mine = false, authorLabel = null) } }
        compose.onAllNodesWithText(stub, useUnmergedTree = true).assertCountEquals(0)
        compose.onAllNodesWithText("hello", useUnmergedTree = true).assertCountEquals(1)
    }

    @Test
    fun a_not_understood_channel_post_lines_as_the_stub() {
        assertEquals(
            "chat-list line: empty post, post with text",
            listOf(stub, "hello"),
            listOf(post(""), post("hello")).map { channelPostLine(it, stub) },
        )
    }
}
