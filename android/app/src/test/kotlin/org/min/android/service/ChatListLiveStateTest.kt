// SPDX-License-Identifier: Apache-2.0
package org.min.android.service

import android.content.Context
import androidx.compose.material3.Text
import androidx.compose.ui.test.junit4.v2.createComposeRule
import androidx.compose.ui.test.onAllNodesWithText
import javax.crypto.spec.SecretKeySpec
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.cancel
import kotlinx.coroutines.launch
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.min.android.MinApp
import org.min.android.addrHex
import org.min.android.navigation.shownName
import org.min.android.security.PrefSealer
import org.min.android.security.cachedMasterKey
import org.min.android.security.forgetMasterKey
import org.min.android.security.sealedContactPrefs
import org.min.android.store.ContactStore
import org.min.android.ui.chat.MsgStatus
import org.min.android.ui.chats.FeedItem
import org.min.android.ui.chats.OwnDelivery
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.shadows.ShadowLooper
import uniffi.min_ffi.ConfigFallback
import uniffi.min_ffi.GroupHistoryItem
import uniffi.min_ffi.HistoryItem
import uniffi.min_ffi.IdentityInfo
import uniffi.min_ffi.NoHandle
import uniffi.min_ffi.NodeApi
import uniffi.min_ffi.RosterInfo
import uniffi.min_ffi.MsgStatus as FfiMsgStatus

/**
 * maintainer acceptance of TASK-677 and TASK-678: what the chat list and the chat
 * really read, from the model down. TASK-677 — `NodeViewModel.unifiedFeed`
 * (the flow `ChatListScreen` collects) carries the delivery of each chat's
 * last own message. TASK-678 — the name the chat and the card are given
 * (`shownName`) follows a rename made on the card, not the route's name.
 */
@RunWith(RobolectricTestRunner::class)
class ChatListLiveStateTest {

    @get:Rule
    val compose = createComposeRule()

    private val me = addrHex("c0")
    private val alice = addrHex("a1")
    private val bob = addrHex("b2")
    private val carol = addrHex("c3")

    /** The account's store as the core would read it. */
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

    private fun row(peer: String, ts: Long, mine: Boolean, status: FfiMsgStatus) = HistoryItem(
        peerHashHex = peer,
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

    /** The address book is sealed prefs; the JVM has no `AndroidKeyStore`. */
    @Before
    fun softwareSealKey() {
        cachedMasterKey(PrefSealer.MASTER_ALIAS) { SecretKeySpec(ByteArray(32) { 7 }, "AES") }
    }

    @After
    fun dropSealKey() = forgetMasterKey(PrefSealer.MASTER_ALIAS)

    private fun model(): NodeViewModel {
        val app = RuntimeEnvironment.getApplication() as MinApp
        app.installNodeApi(
            Store(
                me,
                listOf(
                    row(alice, 1_000, mine = false, FfiMsgStatus.DELIVERED),
                    row(alice, 2_000, mine = true, FfiMsgStatus.DELIVERED),
                    row(bob, 3_000, mine = true, FfiMsgStatus.FAILED),
                    row(carol, 4_000, mine = true, FfiMsgStatus.DELIVERED),
                    row(carol, 5_000, mine = false, FfiMsgStatus.DELIVERED),
                ),
            ),
        )
        app.activeIdentity = "Itest"
        ContactStore(sealedContactPrefs(app.getSharedPreferences(MinApp.PREFS, Context.MODE_PRIVATE))).apply {
            addContact(alice)
            addContact(bob)
            addContact(carol)
        }
        return NodeViewModel(app)
    }

    /** Runs the main looper until [done] holds or two seconds pass; the reads run on IO. */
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
    fun feed_carries_last_own_delivery_state() {
        val vm = model()
        // The feed is shared only while collected, as the chat list does.
        val list = CoroutineScope(Dispatchers.Main.immediate)
        list.launch { vm.unifiedFeed.collect {} }
        try {
            val rows = { vm.unifiedFeed.value.filterIsInstance<FeedItem.Direct>().associateBy { it.peerHashHex } }
            settle { rows().keys.containsAll(listOf(alice, bob, carol)) }
            assertEquals("control: the feed holds the three chats", setOf(alice, bob, carol), rows().keys - me)
            assertEquals("own last, delivered", OwnDelivery(MsgStatus.DELIVERED, read = false), rows().getValue(alice).lastOwn)
            assertEquals("own last, not delivered", OwnDelivery(MsgStatus.FAILED, read = false), rows().getValue(bob).lastOwn)
            assertEquals("the peer's message last: no mark", null, rows().getValue(carol).lastOwn)
        } finally {
            list.cancel()
        }
    }

    @Test
    fun rename_shows_at_once_in_chat_and_card() {
        val vm = model()
        settle { vm.state.value.savedChatHash == me && vm.state.value.chats.any { it.peerHashHex == alice } }
        compose.setContent { Text(shownName(vm, alice, routeName = "Old name")) }
        compose.waitForIdle()
        val shown = { text: String -> compose.onAllNodesWithText(text).fetchSemanticsNodes().isNotEmpty() }

        vm.contacts.setContactName(alice, "Anna")
        settle { vm.state.value.chats.single { it.peerHashHex == alice }.name == "Anna" }
        compose.waitForIdle()
        assertEquals("control: the list has the new name", "Anna", vm.state.value.chats.single { it.peerHashHex == alice }.name)
        assertEquals("the chat and the card show the new name, not the route's", true, shown("Anna"))
        assertEquals("the route's name is gone", false, shown("Old name"))
    }
}
