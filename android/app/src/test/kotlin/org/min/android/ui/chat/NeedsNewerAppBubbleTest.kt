// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.chat

import androidx.compose.ui.test.assertCountEquals
import androidx.compose.ui.test.junit4.v2.createComposeRule
import androidx.compose.ui.test.onAllNodesWithText
import org.junit.Assert.assertEquals
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.min.android.R
import org.min.android.service.NodeStateReducer
import org.min.android.ui.theme.MinTheme
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import uniffi.min_ffi.NodeEvent

/**
 * TASK-686: a received message with nothing to show — the row the core keeps
 * for a message needing a feature this version does not know, or one that
 * carried only fields it does not know — says "needs a newer version of Min"
 * instead of being an empty bubble. Controls: a message with text, a picture
 * or a file, and an unverified one (its body is withheld for another reason),
 * show no stub.
 */
@RunWith(RobolectricTestRunner::class)
class NeedsNewerAppBubbleTest {

    @get:Rule
    val compose = createComposeRule()

    private val stub = RuntimeEnvironment.getApplication().getString(R.string.chat_msg_needs_newer_app)

    @Test
    fun an_empty_received_message_shows_the_stub() {
        compose.setContent { MinTheme { Bubble(ChatMsg("1", mine = false, text = "", timeMs = 0L)) } }
        compose.onAllNodesWithText(stub, useUnmergedTree = true).assertCountEquals(1)
    }

    @Test
    fun a_message_with_something_to_show_has_no_stub() {
        compose.setContent { MinTheme { Bubble(ChatMsg("1", mine = false, text = "Привет", timeMs = 0L)) } }
        compose.onAllNodesWithText(stub, useUnmergedTree = true).assertCountEquals(0)
    }

    @Test
    fun the_stub_rule_names_only_a_verified_received_empty_message() {
        val empty = ChatMsg("1", mine = false, text = "", timeMs = 0L)
        val cases = listOf(
            "empty" to (empty to true),
            "text" to (empty.copy(text = "a") to false),
            "edited to text" to (empty.copy(editContent = "a") to false),
            "picture" to (empty.copy(imageType = "webp") to false),
            "file" to (empty.copy(fileName = "a.bin") to false),
            "file by reference" to (empty.copy(fileIdHex = "00") to false),
            "unverified" to (empty.copy(verified = false) to false),
            "mine" to (empty.copy(mine = true) to false),
            "service row" to (empty.copy(system = true) to false),
        )
        val wrong = cases.filter { (_, c) -> c.first.needsNewerApp() != c.second }.map { it.first }
        assertEquals("cases ${cases.size}", emptyList<String>(), wrong)
    }

    /**
     * TASK-700 (4): a message whose only attachment the core dropped (past
     * the receive cap, or malformed) has nothing to show either, but it is
     * no message from a newer version: its bubble says the attachment did
     * not come. Built the way a live one is, from the event.
     */
    @Test
    fun a_dropped_attachment_is_not_shown_as_the_stub() {
        val dropped = RuntimeEnvironment.getApplication().getString(R.string.chat_msg_attachment_dropped)
        val msg = NodeStateReducer.receivedMessage(received(attachmentsDropped = 1u), nowMs = 0L, index = 0)
        compose.setContent { MinTheme { Bubble(msg) } }
        assertEquals(
            "(stub, dropped-attachment note) shown",
            0 to 1,
            compose.onAllNodesWithText(stub, useUnmergedTree = true).fetchSemanticsNodes().size to
                compose.onAllNodesWithText(dropped, useUnmergedTree = true).fetchSemanticsNodes().size,
        )
    }

    @Test
    fun control_an_empty_message_with_nothing_dropped_keeps_the_stub() {
        val msg = NodeStateReducer.receivedMessage(received(attachmentsDropped = 0u), nowMs = 0L, index = 0)
        compose.setContent { MinTheme { Bubble(msg) } }
        compose.onAllNodesWithText(stub, useUnmergedTree = true).assertCountEquals(1)
    }

    private fun received(attachmentsDropped: UInt) = NodeEvent.LxmfReceived(
        sourceHashHex = "ab".repeat(16),
        timestampUnix = 1.0,
        title = "",
        content = "",
        verified = true,
        replyQuote = null,
        replyTo = null,
        image = null,
        files = emptyList(),
        fileIdHex = null,
        fileName = null,
        voice = false,
        resourceRhashHex = null,
        viaRelay = false,
        receivedAtMs = 1_000L,
        attachmentsDropped = attachmentsDropped,
    )
}
