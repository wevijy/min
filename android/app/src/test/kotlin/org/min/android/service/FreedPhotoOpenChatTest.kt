// SPDX-License-Identifier: Apache-2.0
package org.min.android.service

import android.content.Context
import javax.crypto.spec.SecretKeySpec
import kotlinx.coroutines.runBlocking
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.min.android.MinApp
import org.min.android.addrHex
import org.min.android.security.PrefSealer
import org.min.android.security.cachedMasterKey
import org.min.android.security.forgetMasterKey
import org.min.android.security.sealedContactPrefs
import org.min.android.store.ContactStore
import org.min.android.ui.chat.pictureFreed
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.shadows.ShadowLooper
import uniffi.min_ffi.ConfigFallback
import uniffi.min_ffi.FileLimits
import uniffi.min_ffi.FileUploadMode
import uniffi.min_ffi.FilesClearScope
import uniffi.min_ffi.FilesTally
import uniffi.min_ffi.GroupHistoryItem
import uniffi.min_ffi.HistoryItem
import uniffi.min_ffi.IdentityInfo
import uniffi.min_ffi.NoHandle
import uniffi.min_ffi.NodeApi
import uniffi.min_ffi.RosterInfo
import uniffi.min_ffi.MsgStatus as FfiMsgStatus

/**
 * TASK-858 AC #2: a photo freed from "Data and storage" while its chat is
 * open shows "Photo removed from this phone" in that chat at once: the model the
 * chat reads takes the store's answer again, with no leaving and coming back.
 */
@RunWith(RobolectricTestRunner::class)
class FreedPhotoOpenChatTest {

    private val me = addrHex("c0")
    private val alice = addrHex("a1")
    private val photoBytes = 1_500

    /** The store as the core reads it: the photo is there until a clear frees it. */
    private class Store(private val self: String, var rows: List<HistoryItem>) : NodeApi(NoHandle) {
        var clears = 0
        override fun history(identity: String, limit: UInt): List<HistoryItem> = rows
        override fun contactRequests(identity: String): List<String> = emptyList()
        override fun identityLoad(name: String) = IdentityInfo(name, "", self, "", "", null)
        override fun historyUnreadOlder(identity: String, limit: UInt): Map<String, UInt> = emptyMap()
        override fun groupHistory(identity: String, groupIdHex: String, limit: UInt): List<GroupHistoryItem> =
            emptyList()
        override fun rosterList(identity: String): List<RosterInfo> = emptyList()
        override fun configFallback(): ConfigFallback? = null
        override suspend fun filesClear(
            identity: String,
            scope: FilesClearScope,
            peerHashHex: String?,
            limits: FileLimits,
        ): FilesTally {
            clears++
            rows = rows.map { it.copy(imageSize = null) }
            return FilesTally(1_500uL, 1uL)
        }
    }

    private fun photo(size: UInt?) = HistoryItem(
        peerHashHex = alice,
        mine = true,
        text = "",
        title = null,
        timestampMs = 1_000,
        status = FfiMsgStatus.DELIVERED,
        sendId = "snd-photo",
        verified = true,
        read = true,
        replyQuote = null,
        replyTo = null,
        readAtMs = null,
        heardAtMs = null,
        lxmfTimestampF64 = 1.0,
        reactionMineEmoji = null,
        reactionTheirsEmoji = null,
        editContent = null,
        editAtMs = null,
        deletedAtMs = null,
        imageType = "webp",
        fileName = null,
        imageSize = size,
        fileSize = null,
        fileIdHex = null,
        voice = false,
    )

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
    fun an_open_chat_shows_a_freed_photo_without_reentry() {
        val app = RuntimeEnvironment.getApplication() as MinApp
        // The JVM has no native core to name the node's defaults.
        app.fileLimitDefaults = {
            FileLimits(
                maxSendBytes = 1uL,
                maxDownloadBytes = 1uL,
                autoDownloadBytes = 1uL,
                slowEtaSecs = 1uL,
                keepFilesSecs = 1uL,
                senderHoldSecs = 1uL,
                upload = FileUploadMode.AUTO,
            )
        }
        val store = Store(me, listOf(photo(photoBytes.toUInt())))
        app.installNodeApi(store)
        app.activeIdentity = "Itest"
        ContactStore(sealedContactPrefs(app.getSharedPreferences(MinApp.PREFS, Context.MODE_PRIVATE))).addContact(alice)
        val vm = NodeViewModel(app)
        val shown = { vm.state.value.messages[alice].orEmpty().singleOrNull { it.imageType != null } }
        settle { shown() != null }
        assertEquals("control: the photo is held, with its size", photoBytes, shown()?.imageSize)

        runBlocking { vm.files.clear(FilesClearScope.SENT, alice) }
        settle { shown()?.pictureFreed() == true }

        assertEquals("the clear reached the store", 1, store.clears)
        assertTrue("the open chat says the photo was freed: ${shown()}", shown()?.pictureFreed() == true)
    }
}
