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
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.min.android.service.NodeStateReducer
import org.min.android.service.mergeHistory
import org.min.android.ui.theme.MinTheme
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import uniffi.min_ffi.HistoryItem
import uniffi.min_ffi.MessageArrival
import uniffi.min_ffi.NodeEvent
import uniffi.min_ffi.PeerLink
import uniffi.min_ffi.MsgStatus as FfiMsgStatus

/**
 * TASK-812 (decided 2026-12-16): «Сведения о сообщении» of an incoming message
 * say how it reached the phone — the interface and how many relays it went
 * through — to everyone, from what the core recorded on receipt.
 *
 * The core's half (the receive path stamps the row and the event) is
 * `crates/min-sim/tests/message_arrival_sim.rs` and
 * `a_single_packet_message_records_its_arrival` in `min-node`.
 */
@RunWith(RobolectricTestRunner::class)
class MessageHowItCameTest {

    @get:Rule
    val compose = createComposeRule()

    private val arrivalTag = "chat:${ChatElement.DETAILS_ARRIVAL.name}"

    private fun incoming(arrival: MsgArrival?) =
        ChatMsg("in-1", mine = false, text = "Я на месте", timeMs = 0L, arrival = arrival)

    @Test
    fun incoming_details_say_how_it_came() {
        var shown by mutableStateOf(incoming(MsgArrival(ArrivalVia.WIFI, hops = 1)))
        compose.setContent { MinTheme { MessageDetails(shown, "Анна", showRead = true, nowMs = 0L) } }
        compose.onAllNodesWithText("Wi-Fi, 1 relay", useUnmergedTree = true).assertCountEquals(1)
        compose.onAllNodesWithTag(arrivalTag, useUnmergedTree = true).assertCountEquals(1)
        compose.onAllNodesWithText("From", useUnmergedTree = true).assertCountEquals(1)

        shown = incoming(MsgArrival(ArrivalVia.BLUETOOTH, hops = 0))
        compose.waitForIdle()
        compose.onAllNodesWithText("Bluetooth, directly", useUnmergedTree = true).assertCountEquals(1)

        shown = incoming(MsgArrival(ArrivalVia.INTERNET, hops = 3))
        compose.waitForIdle()
        compose.onAllNodesWithText("Internet, 3 relays", useUnmergedTree = true).assertCountEquals(1)

        // A mail node handed it over: no hop count to that node.
        shown = incoming(MsgArrival(ArrivalVia.INTERNET, hops = 1, mailNode = true))
        compose.waitForIdle()
        compose.onAllNodesWithText("Internet, from the node that kept it", useUnmergedTree = true).assertCountEquals(1)
        compose.onAllNodesWithText("1 relay", substring = true, useUnmergedTree = true).assertCountEquals(0)

        // Not known (an old row, a message from the locked spool): no line, no guess.
        shown = incoming(null)
        compose.waitForIdle()
        compose.onAllNodesWithTag(arrivalTag, useUnmergedTree = true).assertCountEquals(0)
        compose.onAllNodesWithText("From", useUnmergedTree = true).assertCountEquals(1)

        // One's own message keeps its details as they were.
        shown = ChatMsg("out-1", mine = true, text = "Буду", timeMs = 0L, status = MsgStatus.DELIVERED)
        compose.waitForIdle()
        compose.onAllNodesWithTag(arrivalTag, useUnmergedTree = true).assertCountEquals(0)
        compose.onAllNodesWithText("To", useUnmergedTree = true).assertCountEquals(1)
    }

    @Test
    @Config(qualifiers = "ru")
    fun the_russian_arrival_line() {
        var shown by mutableStateOf(incoming(MsgArrival(ArrivalVia.WIFI, hops = 1)))
        compose.setContent { MinTheme { MessageDetails(shown, "Анна", showRead = true, nowMs = 0L) } }
        compose.onAllNodesWithText("Wi-Fi, 1 пересылка", useUnmergedTree = true).assertCountEquals(1)
        shown = incoming(MsgArrival(ArrivalVia.INTERNET, hops = 2))
        compose.waitForIdle()
        compose.onAllNodesWithText("Интернет, 2 пересылки", useUnmergedTree = true).assertCountEquals(1)
        shown = incoming(MsgArrival(ArrivalVia.WIFI, hops = 5))
        compose.waitForIdle()
        compose.onAllNodesWithText("Wi-Fi, 5 пересылок", useUnmergedTree = true).assertCountEquals(1)
        shown = incoming(MsgArrival(ArrivalVia.BLUETOOTH, hops = 0))
        compose.waitForIdle()
        compose.onAllNodesWithText("Bluetooth, напрямую", useUnmergedTree = true).assertCountEquals(1)
        shown = incoming(MsgArrival(ArrivalVia.INTERNET, hops = 0, mailNode = true))
        compose.waitForIdle()
        compose.onAllNodesWithText("Интернет, с узла, где оно ждало", useUnmergedTree = true).assertCountEquals(1)
    }

    /** The core's record reaches the bubble's model live and from the history. */
    @Test
    fun the_arrival_reaches_the_message_live_and_after_restart() {
        val live = NodeStateReducer.receivedMessage(received(MessageArrival(PeerLink.WIFI, 1u)), nowMs = 0L, index = 0)
        assertEquals(MsgArrival(ArrivalVia.WIFI, 1), live.arrival)
        val unknown = NodeStateReducer.receivedMessage(received(null), nowMs = 0L, index = 0)
        assertEquals(null, unknown.arrival)

        val msgMap = mutableMapOf<String, MutableList<ChatMsg>>()
        mergeHistory(
            listOf(
                stored(MessageArrival(PeerLink.TCP, 2u), 1),
                stored(MessageArrival(PeerLink.BLE, 0u), 2),
                stored(MessageArrival(PeerLink.TCP, 0u, mailNode = true), 3),
            ),
            msgMap,
            mutableMapOf(),
            emptySet(),
            { it },
            PreviewLabels("Voice message", "Photo", "Needs a newer Min"),
        )
        assertEquals(
            listOf(
                MsgArrival(ArrivalVia.INTERNET, 2),
                MsgArrival(ArrivalVia.BLUETOOTH, 0),
                MsgArrival(ArrivalVia.INTERNET, 0, mailNode = true),
            ),
            msgMap.getValue(PEER).map { it.arrival },
        )
    }

    private fun received(arrival: MessageArrival?) = NodeEvent.LxmfReceived(
        sourceHashHex = PEER,
        timestampUnix = 1.0,
        title = "",
        content = "hi",
        verified = true,
        replyQuote = null,
        replyTo = null,
        image = null,
        files = emptyList(),
        fileIdHex = null,
        fileName = null,
        voice = false,
        resourceRhashHex = null,
        viaRelay = arrival != null && arrival.hops > 0u,
        receivedAtMs = 1_000L,
        attachmentsDropped = 0u,
        arrival = arrival,
    )

    private fun stored(arrival: MessageArrival, ts: Long) = HistoryItem(
        peerHashHex = PEER,
        mine = false,
        text = "m$ts",
        title = null,
        timestampMs = ts,
        status = FfiMsgStatus.DELIVERED,
        sendId = null,
        verified = true,
        read = true,
        replyQuote = null,
        replyTo = null,
        readAtMs = null,
        heardAtMs = null,
        lxmfTimestampF64 = ts.toDouble(),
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
        arrival = arrival,
    )

    private companion object {
        const val PEER = "cd0123456789abcdef0123456789abcdef0123456789abcd"
    }
}
