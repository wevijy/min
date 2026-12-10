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
import org.min.android.ui.theme.MinTheme
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment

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
}
