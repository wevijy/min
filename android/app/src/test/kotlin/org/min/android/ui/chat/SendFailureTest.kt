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
import org.min.android.ui.theme.MinTheme
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.annotation.Config
import uniffi.min_ffi.FfiProofKind
import uniffi.min_ffi.SendStatus

/**
 * TASK-711: the reason in the node's `Failed` receipt reached no one — the
 * receipt handler kept only the FAILED mark, and the person saw «Не
 * доставлено» with no word of why. The reason now lands on the bubble's
 * model ([NodeStateReducer.applyReceipt], the call the ViewModel makes) and
 * is shown in words, in the bubble and in «Подробнее о сообщении».
 *
 * [FROM_NODE] is every refusal the node sends for a 1:1 message, as it
 * sends it, read from `crates/min-node/src` (`SendStatus::Failed` sites and
 * the `fail_upload_attempt` callers' UI reasons). A detail the node appends
 * (an error, a link id) is given as one sample.
 */
@RunWith(RobolectricTestRunner::class)
@Config(qualifiers = "w360dp-h740dp")
class SendFailureTest {

    @get:Rule
    val compose = createComposeRule()

    private fun str(id: Int) = RuntimeEnvironment.getApplication().getString(id)

    private companion object {
        val FROM_NODE: List<Pair<String, SendFailure>> = listOf(
            "NoPath" to SendFailure.NO_PATH,
            "not delivered: wait period expired" to SendFailure.EXPIRED,
            "no secure session to recipient (call EstablishSecureSession)" to SendFailure.NO_SECURE_SESSION,
            "body exceeds Resource MAX_EFFICIENT_SIZE (1 MiB-1)" to SendFailure.TOO_LARGE,
            "attachment over the inline cap: send it as a file" to SendFailure.ATTACHMENT_TOO_LARGE,
            "file over this device's send limit" to SendFailure.FILE_OVER_LIMIT,
            "long-term queue stores one file attachment: send them one per message" to
                SendFailure.ONE_FILE_PER_MESSAGE,
            "file not found: import it again" to SendFailure.FILE_MISSING,
            "file record unreadable" to SendFailure.FILE_UNREADABLE,
            "file name or type cannot be sent: rename it" to SendFailure.FILE_NAME_REFUSED,
            "lost-during-resolution" to SendFailure.INTERRUPTED_BY_RESTART,
            "resource-transfer-interrupted" to SendFailure.INTERRUPTED_BY_RESTART,
            "classic-envelope-retired" to SendFailure.OLD_FORMAT,
            "bundle-wait-full" to SendFailure.TOO_MANY_WAITING,
            "Resource-Link torn down before delivery" to SendFailure.CONNECTION_LOST,
            "Link vanished right after upgrade" to SendFailure.CONNECTION_LOST,
            "link ${"ab".repeat(16)} session is not active (teardown?)" to SendFailure.CONNECTION_LOST,
            "Resource transfer timed out (no proof)" to SendFailure.PEER_SILENT,
            "Receiver gave up on the transfer" to SendFailure.PEER_GAVE_UP,
            "resource init failed" to SendFailure.TRANSFER_NOT_STARTED,
            "secure resource start_send failed" to SendFailure.TRANSFER_NOT_STARTED,
            "PQ channel to the node did not come up" to SendFailure.NODE_UNREACHABLE,
            "propagation node rejected the upload: malformed envelope" to SendFailure.NODE_MALFORMED,
            "propagation node rejected the upload: envelope stamp not paid" to SendFailure.NODE_NO_STAMP,
            "propagation node dropped the upload: its queue is full" to SendFailure.NODE_FULL,
            "propagation node rejected the upload: this node does not admit you" to SendFailure.NODE_NOT_ADMITTED,
            "propagation node throttled the upload: too many rejects, try later" to SendFailure.NODE_THROTTLED,
            "store: database is locked" to SendFailure.DEVICE_ERROR,
            "ratchet encrypt: unexpected action" to SendFailure.DEVICE_ERROR,
        )

        val SENT = ChatMsg("m1", mine = true, text = "Привет", timeMs = 0L, sendId = "s1")
    }

    @Test
    fun a_refused_send_names_its_reason() {
        // Execution proof: the whole table is walked, one receipt per refusal.
        assertEquals("refusals the node sends for a 1:1 message", 29, FROM_NODE.size)
        val wrong = FROM_NODE.mapNotNull { (reason, kind) ->
            val after = NodeStateReducer.applyReceipt(SENT, SendStatus.Failed(reason))
            val got = after.status to after.failure
            if (got == MsgStatus.FAILED to kind) null else "«$reason» → $got, expected $kind"
        }
        assertEquals("receipts whose reason did not reach the bubble", emptyList<String>(), wrong)

        assertEquals(
            "control: every kind but UNKNOWN is one the node sends",
            SendFailure.entries.toSet() - SendFailure.UNKNOWN,
            FROM_NODE.map { it.second }.toSet(),
        )
        assertEquals(
            "two kinds read the same",
            SendFailure.entries.size,
            SendFailure.entries.map { str(it.words) }.toSet().size,
        )
        val coded = FROM_NODE.filter { (reason, kind) -> str(kind.words).contains(reason, ignoreCase = true) }
        assertEquals("words that are the node's code", emptyList<Pair<String, SendFailure>>(), coded)
    }

    /** CONTROL: a reason this version does not know still says something. */
    @Test
    fun an_unknown_reason_still_says_something() {
        val after = NodeStateReducer.applyReceipt(SENT, SendStatus.Failed("a reason from a newer node"))
        assertEquals(MsgStatus.FAILED, after.status)
        assertEquals(SendFailure.UNKNOWN, after.failure)
        assertEquals(SendFailure.UNKNOWN, sendFailureOf(""))
        assertTrue(str(SendFailure.UNKNOWN.words).isNotBlank())
    }

    /** A reason holds only while the send is failed: a retry and a late delivery drop it. */
    @Test
    fun a_reason_goes_with_the_failure() {
        val failed = NodeStateReducer.applyReceipt(SENT, SendStatus.Failed("NoPath"))
        val retried = NodeStateReducer.applyReceipt(failed, SendStatus.Sending)
        assertEquals(MsgStatus.SENDING, retried.status)
        assertNull(retried.failure)

        val delivered = NodeStateReducer.applyReceipt(SENT, SendStatus.Delivered(FfiProofKind.LXMF))
        val lateFailure = NodeStateReducer.applyReceipt(delivered, SendStatus.Failed("NoPath"))
        assertEquals("a delivered message stays delivered", MsgStatus.DELIVERED, lateFailure.status)
        assertNull(lateFailure.failure)
    }

    /** The last of one's own not delivered says why in its bubble; the others keep their ⚠ words. */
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
