// SPDX-License-Identifier: Apache-2.0
package org.min.android.service

import java.util.concurrent.atomic.AtomicInteger
import javax.crypto.spec.SecretKeySpec
import kotlinx.coroutines.flow.MutableSharedFlow
import kotlinx.coroutines.flow.MutableStateFlow
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.min.android.MinApp
import org.min.android.addrHex
import org.min.android.di.AppContainer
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
 * TASK-547: TASK-544's reread after a content loss that happened before the
 * first binder, on a live [NodeViewModel] rather than on [ContentLossLooks]
 * alone. Init has no identity, so the full history read starts only when the
 * binder appears; the binder already counts a lost content event. The
 * reread must come after that read is applied: the read began before a
 * deletion the lost event was about, and its rows merged after the reread
 * would bring the deleted message back.
 */
@RunWith(RobolectricTestRunner::class)
class ContentLossVmTest {

    private val me = addrHex("c0")
    private val alice = addrHex("a1")

    /**
     * The account's store. The first history read takes its rows at the
     * start and returns them late; the message [gone] is deleted as that
     * read starts, so every later read leaves it out.
     */
    private class Store(private val self: String, private val all: List<HistoryItem>) : NodeApi(NoHandle) {
        val reads = AtomicInteger()

        @Volatile private var rows: List<HistoryItem> = all

        override fun history(identity: String, limit: UInt): List<HistoryItem> {
            val taken = rows
            if (reads.incrementAndGet() == 1) {
                rows = all.filterNot { it.text == GONE }
                Thread.sleep(SLOW_READ_MS)
            }
            return taken
        }

        override fun contactRequests(identity: String): List<String> = emptyList()
        override fun identityLoad(name: String) = IdentityInfo(name, "", self, "", "", null)
        override fun historyUnreadOlder(identity: String, limit: UInt): Map<String, UInt> = emptyMap()
        override fun groupHistory(identity: String, groupIdHex: String, limit: UInt): List<GroupHistoryItem> =
            emptyList()
        override fun rosterList(identity: String): List<RosterInfo> = emptyList()
        override fun configFallback(): ConfigFallback? = null
    }

    private fun row(ts: Long, text: String) = HistoryItem(
        peerHashHex = alice,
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

    /** The active identity is a sealed pref; the JVM has no `AndroidKeyStore`. */
    @Before
    fun softwareSealKey() {
        cachedMasterKey(PrefSealer.MASTER_ALIAS) { SecretKeySpec(ByteArray(32) { 7 }, "AES") }
    }

    @After
    fun dropBinderAndKey() {
        AppContainer.setBinder(null)
        forgetMasterKey(PrefSealer.MASTER_ALIAS)
    }

    /** Runs the main looper until [done] holds or [ms] pass; the reads run on IO. */
    private fun settle(ms: Long, done: () -> Boolean) {
        val until = System.currentTimeMillis() + ms
        while (System.currentTimeMillis() < until) {
            ShadowLooper.idleMainLooper()
            if (done()) return
            Thread.sleep(10)
        }
        ShadowLooper.idleMainLooper()
    }

    /** One start of a model with no identity at init, then a binder whose count says [lost]. */
    private fun bindAfterLoss(lost: Int): Pair<List<String>, Int> {
        val app = RuntimeEnvironment.getApplication() as MinApp
        val store = Store(me, listOf(row(1_000, "kept"), row(2_000, GONE)))
        app.installNodeApi(store)
        val vm = NodeViewModel(app)
        ShadowLooper.idleMainLooper()
        assertEquals("control: no identity at init, nothing read", 0, store.reads.get())

        app.activeIdentity = "Itest"
        AppContainer.setBinder(
            MinBinder(
                nodeApi = store,
                events = MutableSharedFlow<NodeEvent>(),
                transportError = MutableSharedFlow<String>(),
                peers = MutableStateFlow(emptySet()),
                nodeDowns = MutableStateFlow(0L),
                contentLost = MutableStateFlow(lost),
                toldNow = { emptyList() },
                service = MinService(),
            ),
        )
        val texts = { vm.state.value.messages[alice].orEmpty().map { it.text } }
        settle(SETTLE_MS) { store.reads.get() == 2 && texts() == listOf("kept") }
        // A reread due after the slow read has had its time to land too.
        settle(SLOW_READ_MS * 2) { false }
        return texts() to store.reads.get()
    }

    @Test
    fun the_vm_rereads_after_a_loss_before_the_first_binder() {
        assertEquals(
            "a loss before the first binder: the full read, then the reread after it (texts, reads)",
            listOf("kept") to 2,
            bindAfterLoss(lost = 1),
        )
    }

    @Test
    fun no_loss_reads_the_history_once() {
        assertEquals(
            "control: no loss, the one full read and its rows (texts, reads)",
            listOf("kept", GONE) to 1,
            bindAfterLoss(lost = 0),
        )
    }

    private companion object {
        const val GONE = "gone"
        const val SLOW_READ_MS = 300L
        const val SETTLE_MS = 3_000L
    }
}
