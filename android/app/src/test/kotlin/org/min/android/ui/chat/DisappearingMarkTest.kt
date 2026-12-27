// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.chat

import androidx.compose.foundation.layout.Column
import androidx.compose.ui.test.assertCountEquals
import androidx.compose.ui.test.junit4.v2.createComposeRule
import androidx.compose.ui.test.onAllNodesWithContentDescription
import org.junit.Assert.assertEquals
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.min.android.R
import org.min.android.service.mergeHistory
import org.min.android.ui.theme.MinTheme
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.annotation.Config
import uniffi.min_ffi.HistoryItem
import uniffi.min_ffi.MsgStatus as FfiMsgStatus

/**
 * TASK-892: the clock mark followed the chat's timer, so it stood on every
 * message of the chat while the timer was on and on none once it was off. It
 * is the message's own now: the row says whether this copy gets erased.
 */
@RunWith(RobolectricTestRunner::class)
@Config(qualifiers = "w360dp-h740dp")
class DisappearingMarkTest {

    @get:Rule
    val compose = createComposeRule()

    private fun row(ts: Long, mine: Boolean, disappears: Boolean) = HistoryItem(
        peerHashHex = PEER,
        mine = mine,
        text = "m$ts",
        title = null,
        timestampMs = ts,
        status = FfiMsgStatus.DELIVERED,
        sendId = if (mine) "snd-$ts" else null,
        verified = true,
        read = true,
        replyQuote = null,
        replyTo = null,
        readAtMs = null,
        heardAtMs = null,
        lxmfTimestampF64 = null,
        reactionMineEmoji = null,
        reactionTheirsEmoji = null,
        editContent = null,
        editAtMs = null,
        deletedAtMs = null,
        imageType = null,
        fileName = null,
        imageSize = null,
        fileSize = null,
        fileIdHex = null,
        voice = false,
        disappears = disappears,
    )

    @Test
    fun the_disappearing_mark_is_the_messages_own() {
        val chats = mutableMapOf<String, MutableList<ChatMsg>>()
        mergeHistory(
            listOf(
                row(1, mine = true, disappears = false),
                row(2, mine = true, disappears = true),
                row(3, mine = false, disappears = false),
                row(4, mine = false, disappears = true),
            ),
            chats,
            mutableMapOf(),
            emptySet(),
            { it },
            PreviewLabels("Voice message", "Photo", "Needs a newer Min"),
        )
        val rows = chats.getValue(PEER)
        assertEquals(
            "each bubble as its row says",
            listOf("m1" to false, "m2" to true, "m3" to false, "m4" to true),
            rows.map { it.text to it.disappears },
        )
        compose.setContent { MinTheme { Column { rows.forEach { Bubble(it) } } } }
        val mark = RuntimeEnvironment.getApplication().getString(R.string.chat_ephemeral_badge)
        compose.onAllNodesWithContentDescription(mark, substring = true, useUnmergedTree = true).assertCountEquals(2)
    }

    private companion object {
        const val PEER = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
    }
}
