// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.chats

import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.junit4.v2.createComposeRule
import androidx.compose.ui.test.longClick
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performTouchInput
import android.view.WindowManager
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.min.android.R
import org.min.android.ui.chat.ChatMsg
import org.min.android.ui.chat.MsgStatus
import org.min.android.ui.theme.MinTheme
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.shadows.ShadowDialog

/**
 * TASK-673 (decided 2026-12-09): a long press on a chat shows its last
 * messages without reading them, as in Telegram. Opening the chat is what
 * marks it read and sends the receipt (ChatScreen's resume effect), so the
 * peek must show the messages without opening the chat.
 */
@RunWith(RobolectricTestRunner::class)
class ChatPeekTest {

    @get:Rule
    val compose = createComposeRule()

    private val app = RuntimeEnvironment.getApplication()

    private val item = FeedItem.Direct(
        peerHashHex = "ab".repeat(16),
        title = "Alice",
        subtitle = "see you at eight",
        lastActivityMs = 0L,
        unread = 2,
    )

    private val messages = listOf(
        ChatMsg(id = "1", mine = false, text = "are you coming", timeMs = 1_000L, status = MsgStatus.DELIVERED),
        ChatMsg(id = "2", mine = false, text = "see you at eight", timeMs = 2_000L, status = MsgStatus.DELIVERED),
    )

    @Test
    fun peek_does_not_send_a_read_receipt() {
        var opened = 0
        compose.setContent {
            MinTheme {
                DirectRow(
                    item = item,
                    photo = null,
                    onOpen = { opened++ },
                    onTogglePin = {},
                    onRename = {},
                    onBlock = {},
                    onDelete = {},
                    peek = ChatPeekSource(messages = { messages }),
                )
            }
        }
        compose.onNodeWithText("Alice").performTouchInput { longClick() }
        compose.waitForIdle()

        compose.onNodeWithText("are you coming").assertIsDisplayed()
        assertEquals("the peek opened the chat, which marks it read and sends the receipt", 0, opened)

        // Control: opening from the peek is the ordinary open, receipt and all.
        compose.onNodeWithText(app.getString(R.string.chat_peek_open)).performClick()
        compose.waitForIdle()
        assertEquals(1, opened)
    }

    @Test
    fun the_peek_keeps_the_chat_actions() {
        var pinned = 0
        compose.setContent {
            MinTheme {
                DirectRow(
                    item = item,
                    photo = null,
                    onOpen = {},
                    onTogglePin = { pinned++ },
                    onRename = {},
                    onBlock = {},
                    onDelete = {},
                    peek = ChatPeekSource(messages = { messages }),
                )
            }
        }
        compose.onNodeWithText("Alice").performTouchInput { longClick() }
        compose.onNodeWithText(app.getString(R.string.chat_pin)).performClick()
        compose.waitForIdle()
        assertEquals(1, pinned)
    }

    /**
     * Security review 2026-12-09: a peer who asked not to be screenshotted
     * (SCRSEC-2) gets FLAG_SECURE on the chat screen; the peek shows the same
     * messages in a window of its own, so it must hold the flag too.
     */
    @Test
    fun the_peek_of_a_peer_who_asked_for_no_screenshots_is_secure() {
        compose.setContent {
            MinTheme {
                DirectRow(
                    item = item,
                    photo = null,
                    onOpen = {},
                    onTogglePin = {},
                    onRename = {},
                    onBlock = {},
                    onDelete = {},
                    peek = ChatPeekSource(messages = { messages }, secure = true),
                )
            }
        }
        compose.onNodeWithText("Alice").performTouchInput { longClick() }
        compose.waitForIdle()
        val window = ShadowDialog.getLatestDialog()?.window
        val secure = window != null && window.attributes.flags and WindowManager.LayoutParams.FLAG_SECURE != 0
        assertTrue("the peek of a no-screenshot peer can be screenshotted (window $window)", secure)
    }

    @Test
    fun the_peek_of_an_ordinary_peer_is_not_forced_secure() {
        // Control: the flag comes from the peer's request, not from every peek.
        compose.setContent {
            MinTheme {
                DirectRow(
                    item = item,
                    photo = null,
                    onOpen = {},
                    onTogglePin = {},
                    onRename = {},
                    onBlock = {},
                    onDelete = {},
                    peek = ChatPeekSource(messages = { messages }),
                )
            }
        }
        compose.onNodeWithText("Alice").performTouchInput { longClick() }
        compose.waitForIdle()
        val window = ShadowDialog.getLatestDialog()?.window
        assertTrue("no sheet window found", window != null)
        assertFalse(
            "an ordinary peek is secure",
            window!!.attributes.flags and WindowManager.LayoutParams.FLAG_SECURE != 0,
        )
    }
}
