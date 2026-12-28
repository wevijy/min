// SPDX-License-Identifier: Apache-2.0
package org.min.android.service

import android.content.Context
import javax.crypto.spec.SecretKeySpec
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
import org.min.android.security.sealedContactPrefs
import org.min.android.store.ContactStore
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
 * TASK-730: a restore over the account on this phone ("Wipe and restore"
 * on the backup screen) replaced the store in place, but the activity's
 * model kept the chats it had read: in the same process the chat list,
 * Saved and every chat still showed what was written after the backup was
 * made, until the process restarted (emulator 2026-12-14). The model read
 * the history again only when the identity was absent at its start.
 */
@RunWith(RobolectricTestRunner::class)
class RestoreRereadTest {

    private val me = addrHex("c0")
    private val alice = addrHex("a1")
    private val bob = addrHex("b2")

    /** The account's store as the core would read it; [rows] is its history. */
    private class Store(private val self: String) : NodeApi(NoHandle) {
        @Volatile var rows: List<HistoryItem> = emptyList()
        override fun history(identity: String, limit: UInt): List<HistoryItem> = rows
        override fun contactRequests(identity: String): List<String> = emptyList()
        override fun identityLoad(name: String) = IdentityInfo(name, "", self, "", "", null)
        override fun historyUnreadOlder(identity: String, limit: UInt): Map<String, UInt> = emptyMap()
        override fun groupHistory(identity: String, groupIdHex: String, limit: UInt): List<GroupHistoryItem> =
            emptyList()
        override fun rosterList(identity: String): List<RosterInfo> = emptyList()
        override fun configFallback(): ConfigFallback? = null
    }

    private fun row(peer: String, ts: Long, text: String, mine: Boolean) = HistoryItem(
        peerHashHex = peer,
        mine = mine,
        text = text,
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

    /**
     * The active identity and the address book are sealed prefs, and the JVM
     * has no `AndroidKeyStore`: a software key stands in for this test only.
     */
    @Before
    fun softwareSealKey() {
        cachedMasterKey(PrefSealer.MASTER_ALIAS) { SecretKeySpec(ByteArray(32) { 7 }, "AES") }
    }

    @After
    fun dropSealKey() = forgetMasterKey(PrefSealer.MASTER_ALIAS)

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
    fun the_ui_rereads_after_a_restore() {
        val app = RuntimeEnvironment.getApplication() as MinApp
        val store = Store(me)
        app.installNodeApi(store)
        app.activeIdentity = "Itest"
        val book = ContactStore(sealedContactPrefs(app.getSharedPreferences(MinApp.PREFS, Context.MODE_PRIVATE)))

        // What the backup holds: a chat with Alice and two notes in Saved.
        book.addContact(alice)
        val backupRows = listOf(
            row(alice, 1_000, "hi", mine = false),
            row(me, 2_000, "note-one", mine = true),
            row(me, 3_000, "note-two", mine = true),
        )
        val backupBook = book.snapshot()
        // Written after the backup: a third note, and Bob as a contact and a chat.
        book.addContact(bob)
        store.rows = backupRows + row(me, 4_000, "note-after-backup", mine = true) +
            row(bob, 5_000, "from-bob", mine = false)

        val vm = NodeViewModel(app)
        val saved = { vm.state.value.messages[me].orEmpty().map { it.text } }
        val chats = { vm.state.value.chats.map { it.peerHashHex }.toSet() }
        val contacts = { vm.state.value.contacts }
        settle { saved().size == 3 && bob in chats() && vm.state.value.savedChatHash == me }
        assertEquals(
            "control: Saved shows what the store holds",
            listOf("note-one", "note-two", "note-after-backup"),
            saved(),
        )
        assertEquals("control: the chat list has Bob", setOf(me, alice, bob), chats())
        assertEquals("control: the contacts have Bob", setOf(alice, bob), contacts())

        // The restore: the store and the address book become the backup's,
        // and the restore says the account was put in place.
        store.rows = backupRows
        book.restoreSnapshot(backupBook)
        AppContainer.accountSwapped()
        settle { saved().size == 2 && bob !in chats() }

        assertEquals("Saved shows the restored notes only", listOf("note-one", "note-two"), saved())
        assertEquals("the chat list shows the restored chats only", setOf(me, alice), chats())
        assertEquals("the chat written after the backup is gone", null, vm.state.value.messages[bob])
        assertEquals("the contacts are the restored book", setOf(alice), contacts())
        assertEquals("Saved is still found by the account's address", me, vm.state.value.savedChatHash)
    }
}
