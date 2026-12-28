// SPDX-License-Identifier: Apache-2.0
package org.min.android.service

import javax.crypto.spec.SecretKeySpec
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.min.android.MinApp
import org.min.android.R
import org.min.android.addrHex
import org.min.android.security.PrefSealer
import org.min.android.security.cachedMasterKey
import org.min.android.security.forgetMasterKey
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.shadows.ShadowLooper
import uniffi.min_ffi.ConfigFallback
import uniffi.min_ffi.GroupHistoryItem
import uniffi.min_ffi.HistoryItem
import uniffi.min_ffi.IdentityInfo
import uniffi.min_ffi.NoHandle
import uniffi.min_ffi.NodeApi
import uniffi.min_ffi.NodeEvent
import uniffi.min_ffi.RosterInfo
import uniffi.min_ffi.MsgStatus as FfiMsgStatus

/**
 * TASK-700 (1): a received message this version cannot show draws "needs a
 * newer version of Min" in its bubble (TASK-686), and its chat-list line
 * said nothing. The line now says what the bubble says, on both ways a line
 * is made: the history read and a live message. Controls: a message with
 * text keeps its text, and an unverified empty one (its body withheld for
 * another reason) gets no stub.
 */
@RunWith(RobolectricTestRunner::class)
class NeedsNewerAppPreviewTest {

    private val me = addrHex("c0")
    private val stored = addrHex("a1")
    private val storedText = addrHex("b2")
    private val live = addrHex("d3")
    private val liveUnverified = addrHex("e4")

    private class Store(private val self: String, private val rows: List<HistoryItem>) : NodeApi(NoHandle) {
        override fun history(identity: String, limit: UInt): List<HistoryItem> = rows
        override fun contactRequests(identity: String): List<String> = emptyList()
        override fun identityLoad(name: String) = IdentityInfo(name, "", self, "", "", null)
        override fun historyUnreadOlder(identity: String, limit: UInt): Map<String, UInt> = emptyMap()
        override fun groupHistory(identity: String, groupIdHex: String, limit: UInt): List<GroupHistoryItem> =
            emptyList()
        override fun rosterList(identity: String): List<RosterInfo> = emptyList()
        override fun configFallback(): ConfigFallback? = null
    }

    private fun row(peer: String, ts: Long, text: String) = HistoryItem(
        peerHashHex = peer,
        mine = false,
        text = text,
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
        lxmfTimestampF64 = ts / 1000.0,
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
    )

    private fun received(peer: String, ts: Double, verified: Boolean) = NodeEvent.LxmfReceived(
        sourceHashHex = peer,
        timestampUnix = ts,
        title = "",
        content = "",
        verified = verified,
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

    @Before
    fun softwareSealKey() {
        cachedMasterKey(PrefSealer.MASTER_ALIAS) { SecretKeySpec(ByteArray(32) { 7 }, "AES") }
    }

    @After
    fun dropSealKey() = forgetMasterKey(PrefSealer.MASTER_ALIAS)

    private fun settle(done: () -> Boolean) {
        val until = System.currentTimeMillis() + 2_000
        while (System.currentTimeMillis() < until) {
            ShadowLooper.idleMainLooper()
            if (done()) return
            Thread.sleep(10)
        }
        ShadowLooper.idleMainLooper()
    }

    @Test
    fun a_not_understood_message_previews_as_the_stub() {
        val app = RuntimeEnvironment.getApplication() as MinApp
        val stub = app.getString(R.string.chat_msg_needs_newer_app)
        app.installNodeApi(Store(me, listOf(row(stored, 1_000, ""), row(storedText, 2_000, "hi"))))
        app.activeIdentity = "Itest"
        val vm = NodeViewModel(app)
        val line = { peer: String -> vm.state.value.chats.firstOrNull { it.peerHashHex == peer }?.lastText }
        settle { line(stored) != null && line(storedText) != null }

        vm.reduce(received(live, 3.0, verified = true))
        vm.reduce(received(liveUnverified, 4.0, verified = false))

        val lines = listOf(stored, storedText, live, liveUnverified).map(line)
        assertEquals(
            "chat-list lines: from the history (stub, text), live (stub, unverified)",
            listOf(stub, "hi", stub, ""),
            lines,
        )
    }
}
