// SPDX-License-Identifier: Apache-2.0
package org.min.android.service

import org.junit.Assert.assertEquals
import org.junit.Test
import org.junit.runner.RunWith
import org.min.android.MinApp
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.shadows.ShadowLooper
import uniffi.min_ffi.NodeEvent

/**
 * TASK-526: the core erases an incoming disappearing message when its timer
 * runs out and says so with `MessageExpired` (TASK-520). The notification
 * dropped it; the model of the open chat did not, so its bubble and the
 * chat-list line kept the erased text until the history was read again.
 * The model has no timer of its own: `LxmfReceived` carries no TTL.
 */
@RunWith(RobolectricTestRunner::class)
class ExpiredMessageTest {

    private val peer = "ab".repeat(16)

    private fun received(ts: Double, text: String) = NodeEvent.LxmfReceived(
        sourceHashHex = peer,
        timestampUnix = ts,
        title = "",
        content = text,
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
        receivedAtMs = (ts * 1000).toLong(),
        attachmentsDropped = 0u,
    )

    @Test
    fun an_expired_message_leaves_the_open_chat() {
        val vm = NodeViewModel(RuntimeEnvironment.getApplication() as MinApp)
        ShadowLooper.idleMainLooper()
        vm.reduce(received(1_700_000_001.0, "kept"))
        vm.reduce(received(1_700_000_002.0, "disappearing"))
        val texts = { vm.state.value.messages[peer].orEmpty().map { it.text } }
        val preview = { vm.state.value.chats.single { it.peerHashHex == peer } }
        assertEquals("control: both bubbles shown", listOf("kept", "disappearing"), texts())
        assertEquals("control: the line shows the last one", "disappearing", preview().lastText)

        vm.reduce(NodeEvent.MessageExpired(peerHashHex = peer, targetTsF64 = 1_700_000_002.0))

        assertEquals("the expired bubble leaves the chat", listOf("kept"), texts())
        assertEquals("the chat list shows what is left", "kept", preview().lastText)

        vm.reduce(NodeEvent.MessageExpired(peerHashHex = peer, targetTsF64 = 1_700_000_009.0))
        assertEquals("control: an unknown stamp changes nothing", listOf("kept"), texts())
    }
}
