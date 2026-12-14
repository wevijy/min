// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.chat

import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.compose.ui.test.assertCountEquals
import androidx.compose.ui.test.junit4.v2.createComposeRule
import androidx.compose.ui.test.onAllNodesWithTag
import androidx.compose.ui.test.onAllNodesWithText
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.min.android.service.NodeStateReducer
import org.min.android.service.mergeHistory
import org.min.android.ui.theme.MinTheme
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.annotation.Config
import uniffi.min_ffi.FfiProofKind
import uniffi.min_ffi.HistoryItem
import uniffi.min_ffi.SendFailReason
import uniffi.min_ffi.SendStatus
import uniffi.min_ffi.MsgStatus as FfiMsgStatus

/**
 * TASK-711: the reason in the node's `Failed` receipt reached no one — the
 * receipt handler kept only the FAILED mark, and the person saw «Не
 * доставлено» with no word of why. The reason now lands on the bubble's
 * model ([NodeStateReducer.applyReceipt], the call the ViewModel makes) and
 * is shown in words, in the bubble and in «Подробнее о сообщении».
 *
 * TASK-728: the node names the reason ([SendFailReason]) instead of sending
 * text, and a buried send keeps it in the history across a restart.
 */
@RunWith(RobolectricTestRunner::class)
@Config(qualifiers = "w360dp-h740dp")
class SendFailureTest {

    @get:Rule
    val compose = createComposeRule()

    private fun str(id: Int) = RuntimeEnvironment.getApplication().getString(id)

    private companion object {
        /** Reasons of group, channel and roster sends: no 1:1 bubble shows them. */
        val NOT_ONE_TO_ONE = setOf(
            SendFailReason.NOT_A_CHANNEL_POST,
            SendFailReason.GROUP_UNKNOWN,
            SendFailReason.NO_GROUP_MEMBERS,
            SendFailReason.ROSTER_UNKNOWN,
            SendFailReason.NOT_ROSTER_OWNER,
        )
        val SENT = ChatMsg("m1", mine = true, text = "Привет", timeMs = 0L, sendId = "s1")
        const val PEER = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"

        fun stored(status: FfiMsgStatus, failure: SendFailReason?, ts: Long, mine: Boolean = true) = HistoryItem(
            peerHashHex = PEER,
            mine = mine,
            text = "m$ts",
            title = null,
            timestampMs = ts,
            status = status,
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
            failure = failure,
        )
    }

    @Test
    fun a_refused_send_names_its_reason() {
        // Execution proof: every reason the node names is walked.
        assertEquals("reasons the node names", 29, SendFailReason.entries.size)
        val wrong = SendFailReason.entries.mapNotNull { reason ->
            val after = NodeStateReducer.applyReceipt(SENT, SendStatus.Failed(reason))
            val got = after.status to after.failure
            if (got == MsgStatus.FAILED to sendFailureOf(reason)) null else "$reason → $got"
        }
        assertEquals("receipts whose reason did not reach the bubble", emptyList<String>(), wrong)

        val oneToOne = SendFailReason.entries.filter { it !in NOT_ONE_TO_ONE }
        assertEquals(
            "control: every kind but UNKNOWN is a 1:1 reason's, one each",
            (SendFailure.entries - SendFailure.UNKNOWN).toSet(),
            oneToOne.map(::sendFailureOf).toSet(),
        )
        assertEquals("one kind per 1:1 reason", oneToOne.size, oneToOne.map(::sendFailureOf).toSet().size)
        assertEquals(
            "two kinds read the same",
            SendFailure.entries.size,
            SendFailure.entries.map { str(it.words) }.toSet().size,
        )
        val coded = SendFailure.entries.filter { str(it.words).contains('_') }
        assertEquals("words that read as a code", emptyList<SendFailure>(), coded)
    }

    /** A reason of a group, channel or roster send still says something. */
    @Test
    fun a_reason_with_no_words_of_its_own_still_says_something() {
        for (reason in NOT_ONE_TO_ONE) {
            val after = NodeStateReducer.applyReceipt(SENT, SendStatus.Failed(reason))
            assertEquals(MsgStatus.FAILED, after.status)
            assertEquals("$reason", SendFailure.UNKNOWN, after.failure)
        }
        assertTrue(str(SendFailure.UNKNOWN.words).isNotBlank())
    }

    /** A reason holds only while the send is failed: a retry and a late delivery drop it. */
    @Test
    fun a_reason_goes_with_the_failure() {
        val failed = NodeStateReducer.applyReceipt(SENT, SendStatus.Failed(SendFailReason.NO_PATH))
        val retried = NodeStateReducer.applyReceipt(failed, SendStatus.Sending)
        assertEquals(MsgStatus.SENDING, retried.status)
        assertNull(retried.failure)

        val delivered = NodeStateReducer.applyReceipt(SENT, SendStatus.Delivered(FfiProofKind.LXMF))
        val lateFailure = NodeStateReducer.applyReceipt(delivered, SendStatus.Failed(SendFailReason.NO_PATH))
        assertEquals("a delivered message stays delivered", MsgStatus.DELIVERED, lateFailure.status)
        assertNull(lateFailure.failure)
    }

    /**
     * TASK-728 AC#2, the app's half: the history read after a restart carries
     * the reason the node stored, and the last of one's own not delivered
     * says it in words. The node's half is the Rust test of the same name
     * (`crates/min-ffi/tests/ffi_lifecycle.rs`).
     */
    @Test
    fun a_refused_send_keeps_its_reason_after_restart() {
        val msgMap = mutableMapOf<String, MutableList<ChatMsg>>()
        mergeHistory(
            listOf(
                stored(FfiMsgStatus.FAILED, null, 1),
                stored(FfiMsgStatus.DELIVERED, null, 2, mine = false),
                stored(FfiMsgStatus.FAILED, SendFailReason.NO_PATH, 3),
            ),
            msgMap,
            mutableMapOf(),
            emptySet(),
            { it },
            PreviewLabels("Voice message", "Photo", "Needs a newer Min"),
        )
        val chat = msgMap.getValue(PEER)
        assertEquals(
            "a row buried before reasons were stored has none; the incoming one none",
            listOf(null, null, SendFailure.NO_PATH),
            chat.map { it.failure },
        )
        val last = chat.single { it.id == lastFailedId(chat) }
        val words = str(SendFailure.NO_PATH.words)
        compose.setContent { MinTheme { Bubble(last, wordsShown = true) } }
        compose.onAllNodesWithText(words, useUnmergedTree = true).assertCountEquals(1)
        compose.onAllNodesWithTag("chat:${ChatElement.FAILED_REASON.name}", useUnmergedTree = true).assertCountEquals(1)
    }

    @Test
    fun the_last_failed_bubble_says_why() {
        val failed = SENT.copy(status = MsgStatus.FAILED, failure = SendFailure.FILE_OVER_LIMIT)
        val words = str(SendFailure.FILE_OVER_LIMIT.words)
        var shown by mutableStateOf(true)
        compose.setContent { MinTheme { Bubble(failed, wordsShown = shown) } }
        compose.onAllNodesWithText(words, useUnmergedTree = true).assertCountEquals(1)
        compose.onAllNodesWithTag("chat:${ChatElement.FAILED_REASON.name}", useUnmergedTree = true).assertCountEquals(1)

        shown = false
        compose.waitForIdle()
        compose.onAllNodesWithText(words, useUnmergedTree = true).assertCountEquals(0)
        compose.onAllNodesWithTag("chat:${ChatElement.FAILED_WORDS.name}", useUnmergedTree = true).assertCountEquals(1)

        val earlier = failed.copy(id = "m0", sendId = "s0")
        val other = SENT.copy(id = "m2", sendId = "s2", status = MsgStatus.DELIVERED)
        assertEquals("m1", lastFailedId(listOf(earlier, failed, other)))
        assertNull(lastFailedId(listOf(other)))
    }

    @Test
    fun message_details_say_why() {
        val failed = SENT.copy(status = MsgStatus.FAILED, failure = SendFailure.NODE_NO_STAMP)
        compose.setContent { MinTheme { MessageDetails(failed, "Анна", showRead = true, nowMs = 0L) } }
        compose.onAllNodesWithText(str(SendFailure.NODE_NO_STAMP.words), useUnmergedTree = true).assertCountEquals(1)
        compose.onAllNodesWithTag("chat:${ChatElement.DETAILS_REASON.name}", useUnmergedTree = true).assertCountEquals(1)
        assertFalse(str(SendFailure.NODE_NO_STAMP.words).contains("stamp not paid"))
    }
}
