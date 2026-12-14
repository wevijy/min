// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.chats

import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.compose.ui.semantics.SemanticsProperties
import androidx.compose.ui.semantics.getOrNull
import androidx.compose.ui.test.junit4.v2.createComposeRule
import androidx.compose.ui.test.onAllNodesWithTag
import org.junit.Assert.assertEquals
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.min.android.R
import org.min.android.ui.chat.ChatMsg
import org.min.android.ui.chat.MsgStatus
import org.min.android.ui.theme.MinTheme
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment

/**
 * TASK-677 (question 7 of the design page `chats-v1`, decided 2026-12-09): the
 * chat row tells the delivery state of the chat's last message when it is
 * one's own, with the bubble's mark — the clock on its way, ✓ delivered,
 * ✓✓ read, ⚠ not delivered. A failure is never hidden, not even by a draft.
 */
@RunWith(RobolectricTestRunner::class)
class ChatRowDeliveryTest {

    @get:Rule
    val compose = createComposeRule()

    private val app = RuntimeEnvironment.getApplication()

    private fun mine(status: MsgStatus, readAtMs: Long? = null) =
        ChatMsg(id = "m", mine = true, text = "see you", timeMs = 2_000L, status = status, readAtMs = readAtMs)

    private val theirs = ChatMsg(id = "t", mine = false, text = "ok", timeMs = 3_000L, status = MsgStatus.DELIVERED)

    private fun row(lastOwn: OwnDelivery?, draft: String? = null) = FeedItem.Direct(
        peerHashHex = "ab".repeat(16),
        title = "Alice",
        subtitle = "see you",
        lastActivityMs = 0L,
        unread = 0,
        draft = draft,
        lastOwn = lastOwn,
    )

    @Test
    fun chat_row_shows_last_own_delivery_state() {
        // The feed's source: the last message of the chat, when it is one's own.
        assertEquals(OwnDelivery(MsgStatus.DELIVERED, read = false), lastOwnDelivery(listOf(theirs, mine(MsgStatus.DELIVERED))))
        assertEquals(OwnDelivery(MsgStatus.FAILED, read = false), lastOwnDelivery(listOf(mine(MsgStatus.FAILED))))
        assertEquals(
            "read while the receipt said «on its way»: delivered and read, as the bubble shows it",
            OwnDelivery(MsgStatus.DELIVERED, read = true),
            lastOwnDelivery(listOf(mine(MsgStatus.SENDING, readAtMs = 9L))),
        )
        assertEquals("the peer's message is the last one", null, lastOwnDelivery(listOf(mine(MsgStatus.DELIVERED), theirs)))
        assertEquals("a note in Saved has no delivery", null, lastOwnDelivery(listOf(mine(MsgStatus.LOCAL))))
        assertEquals(
            "a service line is not a message",
            OwnDelivery(MsgStatus.SENDING, read = false),
            lastOwnDelivery(listOf(mine(MsgStatus.SENDING), ChatMsg(id = "s", mine = false, text = "x", timeMs = 4L, system = true))),
        )
        assertEquals(null, lastOwnDelivery(null))

        // The row draws it.
        var item by mutableStateOf(row(OwnDelivery(MsgStatus.DELIVERED, read = false)))
        var showRead by mutableStateOf(true)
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
                    showRead = showRead,
                )
            }
        }
        assertEquals("delivered", listOf(app.getString(R.string.msg_status_delivered)), marks())

        item = row(OwnDelivery(MsgStatus.DELIVERED, read = true))
        assertEquals("read", listOf(app.getString(R.string.msg_status_read)), marks())
        showRead = false
        assertEquals("read marks turned off: delivered", listOf(app.getString(R.string.msg_status_delivered)), marks())

        item = row(OwnDelivery(MsgStatus.SENDING, read = false))
        assertEquals("on its way", listOf(app.getString(R.string.msg_status_pending)), marks())

        item = row(OwnDelivery(MsgStatus.FAILED, read = false))
        assertEquals("not delivered", listOf(app.getString(R.string.msg_status_failed)), marks())

        item = row(OwnDelivery(MsgStatus.FAILED, read = false), draft = "later")
        assertEquals("a draft does not hide a failure", listOf(app.getString(R.string.msg_status_failed)), marks())

        item = row(OwnDelivery(MsgStatus.DELIVERED, read = false), draft = "later")
        assertEquals("the draft line is not the last message", emptyList<String>(), marks())

        item = row(null)
        assertEquals("the last message is the peer's", emptyList<String>(), marks())
    }

    /** What the row's delivery mark says, one entry per mark drawn. */
    private fun marks(): List<String> {
        compose.waitForIdle()
        return compose.onAllNodesWithTag("place:${ChatsPlace.ROW_DELIVERY.name}", useUnmergedTree = true)
            .fetchSemanticsNodes()
            .map { it.config.getOrNull(SemanticsProperties.ContentDescription)?.joinToString().orEmpty() }
    }
}
