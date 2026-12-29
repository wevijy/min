// SPDX-License-Identifier: Apache-2.0
package org.min.android.service

import android.content.Context
import javax.crypto.spec.SecretKeySpec
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.min.android.MainSourceTree
import org.min.android.MinApp
import org.min.android.addrHex
import org.min.android.di.AppContainer
import org.min.android.security.AppLockVault
import org.min.android.security.PrefSealer
import org.min.android.security.cachedMasterKey
import org.min.android.security.forgetMasterKey
import org.min.android.security.sealedContactPrefs
import org.min.android.store.AccountPrefs
import org.min.android.store.ChannelHideStore
import org.min.android.store.ChatMuteStore
import org.min.android.store.ChatPinStore
import org.min.android.store.ContactStore
import org.min.android.store.GroupStore
import org.min.android.store.ProfileStore
import org.min.android.store.PropagationNodeStore
import org.min.android.ui.draft.DirectDrafts
import org.min.android.ui.onboarding.PhraseCheckFlag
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

/**
 * TASK-732: a restore of another account over the one on this phone carried
 * the pins, hidden channels, groups and the rest the phone keeps for its
 * account into the restored one, and after a restart too: they live in the
 * phone's prefs, beside the store the restore replaces. The same account
 * restored keeps them.
 */
@RunWith(RobolectricTestRunner::class)
class RestoreAccountPrefsTest {

    private val old = addrHex("c0")
    private val other = addrHex("d4")
    private val bob = addrHex("b2")
    private val channel = addrHex("e5")
    private val group = addrHex("f6")
    private val relayNode = addrHex("9a")

    /** An account's store as the core would read it: empty, under [self]. */
    private class Store(private val self: String) : NodeApi(NoHandle) {
        override fun history(identity: String, limit: UInt): List<HistoryItem> = emptyList()
        override fun contactRequests(identity: String): List<String> = emptyList()
        override fun identityLoad(name: String) = IdentityInfo(name, "", self, "", "", null)
        override fun historyUnreadOlder(identity: String, limit: UInt): Map<String, UInt> = emptyMap()
        override fun groupHistory(identity: String, groupIdHex: String, limit: UInt): List<GroupHistoryItem> =
            emptyList()
        override fun rosterList(identity: String): List<RosterInfo> = emptyList()
        override fun configFallback(): ConfigFallback? = null
    }

    @Before
    fun softwareSealKey() {
        cachedMasterKey(PrefSealer.MASTER_ALIAS) { SecretKeySpec(ByteArray(32) { 7 }, "AES") }
    }

    @After
    fun dropSealKey() {
        DirectDrafts.clear()
        forgetMasterKey(PrefSealer.MASTER_ALIAS)
    }

    private fun settle(done: () -> Boolean) {
        val until = System.currentTimeMillis() + 2_000
        while (System.currentTimeMillis() < until) {
            ShadowLooper.idleMainLooper()
            if (done()) return
            Thread.sleep(10)
        }
        ShadowLooper.idleMainLooper()
    }

    private val app get() = RuntimeEnvironment.getApplication() as MinApp
    private fun sealed() = sealedContactPrefs(app.getSharedPreferences(MinApp.PREFS, Context.MODE_PRIVATE))

    /**
     * The phone holds the account "Old": a pinned chat, a muted and hidden
     * channel, a group, its own status, Bob in the book, a draft to Bob, a
     * phrase check owed. And the phone's own: Wi-Fi off, read receipts off,
     * a delivery node heard.
     */
    private fun oldAccountOnThePhone(): NodeViewModel {
        app.installNodeApi(Store(old))
        app.activeIdentity = "Old"
        ChatPinStore(sealed()).setPinned("d:$bob", true)
        ChatMuteStore(sealed()).setMuted(channel, true)
        ChannelHideStore(sealed()).setHidden(channel, true)
        GroupStore(sealed()).apply {
            setName(group, "Old friends")
            addKnownMember(group, bob)
        }
        ProfileStore(sealed()).setStatusText("Old", "old status")
        ContactStore(sealed()).apply {
            addContact(bob)
            setName(bob, "Bob")
        }
        PhraseCheckFlag(app.prefs).pending = true
        DirectDrafts.put("Old", bob, "old draft to Bob")
        app.prefs.edit()
            .putBoolean(MinApp.KEY_WIFI_ON, false)
            .putBoolean(MinApp.KEY_SEND_READ_RECEIPTS, false)
            .commit()
        PropagationNodeStore(sealed()).record(relayNode, "relay", 0, true, 1_000)

        val vm = NodeViewModel(app)
        settle { vm.state.value.groups.isNotEmpty() && bob in vm.state.value.contacts }
        assertEquals("control: the pin is shown", setOf("d:$bob"), vm.state.value.pinnedChats)
        assertEquals("control: the hidden channel is shown", setOf(channel), vm.state.value.hiddenChannels)
        assertEquals("control: the group is shown", listOf("Old friends"), vm.state.value.groups.map { it.name })
        assertEquals("control: Bob is a contact", setOf(bob), vm.state.value.contacts)
        assertEquals("control: the draft to Bob is shown", "old draft to Bob", vm.state.value.drafts[bob])
        return vm
    }

    /** The restore as `RestoreFlow` runs it once the backup applied, then its finish. */
    private fun restore(name: String, address: String, contactsRestored: Boolean) {
        val keys = app.prefs.all.keys.toSet()
        assertTrue(
            "the disk took the drop",
            AccountPrefs.afterRestore(keys, AppLockVault.sharedStore(app.prefs), old, address, contactsRestored),
        )
        app.activeIdentity = name
        app.resetNode()
        app.installNodeApi(Store(address))
        AppContainer.accountSwapped()
    }

    private fun accountKeys(): Set<String> = app.prefs.all.keys.filter(AccountPrefs::isAccountKey).toSet()

    @Test
    fun a_restore_of_another_account_drops_the_old_account_settings() {
        val vm = oldAccountOnThePhone()
        val epoch = vm.state.value.filesEpoch

        restore("Other", other, contactsRestored = false)
        settle { vm.state.value.filesEpoch > epoch && vm.state.value.savedChatHash == other }

        assertEquals("no pin of the old account", emptySet<String>(), vm.state.value.pinnedChats)
        assertEquals("no hidden channel of the old account", emptySet<String>(), vm.state.value.hiddenChannels)
        assertEquals("no group of the old account", emptyList<String>(), vm.state.value.groups.map { it.name })
        assertEquals("no contact of the old account", emptySet<String>(), vm.state.value.contacts)
        assertEquals("no draft of the old account", null, vm.state.value.drafts[bob])
        assertEquals("no account key left in the prefs", emptySet<String>(), accountKeys())
        assertFalse("the mute is gone", ChatMuteStore(sealed()).isMuted(channel))
        assertEquals("the old status is gone", null, ProfileStore(sealed()).statusText("Old"))
        assertFalse("no phrase check owed for the old account", PhraseCheckFlag(app.prefs).pending)

        // A restart: a fresh model reads the prefs alone.
        val fresh = NodeViewModel(app)
        settle { fresh.state.value.savedChatHash == other }
        assertEquals("after a restart: no pin", emptySet<String>(), fresh.state.value.pinnedChats)
        assertEquals("after a restart: no hidden channel", emptySet<String>(), fresh.state.value.hiddenChannels)
        assertEquals("after a restart: no group", emptyList<String>(), fresh.state.value.groups.map { it.name })

        // The phone's own stay.
        assertFalse("Wi-Fi stays off", app.prefs.getBoolean(MinApp.KEY_WIFI_ON, true))
        assertFalse("read receipts stay off", app.prefs.getBoolean(MinApp.KEY_SEND_READ_RECEIPTS, true))
        assertEquals(
            "the delivery node heard stays",
            listOf(relayNode),
            PropagationNodeStore(sealed()).known().map { it.destinationHashHex },
        )
    }

    /** TASK-931: a later switch of Wi-Fi sends the model's nodes too, so it must hold the restored ones. */
    @Test
    fun the_open_model_takes_the_restored_nodes() {
        val vm = oldAccountOnThePhone()
        assertEquals("scene", emptyList<String>(), vm.state.value.activeNodes)
        val epoch = vm.state.value.filesEpoch
        app.nodeAddresses = listOf("node.example:4242")
        app.activeNodes = listOf("node.example:4242")
        app.tcpOn = true

        restore("Other", other, contactsRestored = false)
        settle { vm.state.value.filesEpoch > epoch }

        assertEquals(listOf("node.example:4242"), vm.state.value.activeNodes)
        assertTrue(vm.state.value.tcpOn)
    }

    @Test
    fun a_restore_of_the_same_account_keeps_its_settings() {
        val vm = oldAccountOnThePhone()
        val before = accountKeys()
        val epoch = vm.state.value.filesEpoch

        restore("Old", old.uppercase(), contactsRestored = false)
        settle { vm.state.value.filesEpoch > epoch && vm.state.value.savedChatHash.equals(old, ignoreCase = true) }

        assertEquals("every account key stays", before, accountKeys())
        assertEquals("the pin stays", setOf("d:$bob"), vm.state.value.pinnedChats)
        assertEquals("the hidden channel stays", setOf(channel), vm.state.value.hiddenChannels)
        assertEquals("the group stays", listOf("Old friends"), vm.state.value.groups.map { it.name })
        assertEquals("Bob stays", setOf(bob), vm.state.value.contacts)
        assertTrue("the mute stays", ChatMuteStore(sealed()).isMuted(channel))
        assertEquals("the status stays", "old status", ProfileStore(sealed()).statusText("Old"))
        assertTrue("the phrase check stays owed", PhraseCheckFlag(app.prefs).pending)
    }

    @Test
    fun a_backup_with_its_book_keeps_the_book_it_put_in_place() {
        oldAccountOnThePhone()
        // The restore put the backup's book in place: Alice, not Bob.
        val alice = addrHex("a1")
        ContactStore(sealed()).apply {
            forget(bob)
            addContact(alice)
        }

        restore("Other", other, contactsRestored = true)

        assertEquals("the restored book stays", setOf(alice), ContactStore(sealed()).contacts())
        assertEquals("the pin goes", emptySet<String>(), ChatPinStore(sealed()).pinned())
    }

    /**
     * Security review of `665aff5c`: a backup's book that does not apply
     * (cut, or of a layout this build does not read) leaves the phone's book
     * as it was, so it must not count as put in place: the old account's
     * contacts would stay in the restored one.
     */
    @Test
    fun a_backup_book_that_does_not_apply_leaves_no_old_contact() {
        oldAccountOnThePhone()
        val book = ContactStore(sealed())
        val good = book.snapshot()
        val cut = good.copyOf(good.size - 3)

        val applied = book.restoreSnapshot(cut)
        restore("Other", other, contactsRestored = applied != null)

        assertEquals("no contact key of the old account", emptySet<String>(), app.prefs.all.keys.filter(AccountPrefs::isContactKey).toSet())
        assertEquals("the cut book was not applied", null, applied)
    }

    /**
     * The restore itself runs the drop above (the scenes call it as the
     * restore does): once, only after the restore applied, with the book's
     * mark set where the backup's book is put in place.
     */
    @Test
    fun the_restore_drops_once_it_applied() {
        val flow = MainSourceTree.file("ui/backup/RestoreFlow.kt").readText()
        val applied = flow.substringAfter("}.onSuccess {").substringBefore("}.onFailure {")
        assertEquals("the drop runs in the restore", 1, Regex("""AccountPrefs\.afterRestore\(""").findAll(flow).count())
        assertTrue("the drop runs once the restore applied", "AccountPrefs.afterRestore(" in applied)
        assertTrue(
            "the book's mark is the book put in place, not its presence",
            Regex("""contactsRestored = ContactStore\([^\n]*\)\s*\.restoreSnapshot\(it\) != null""").containsMatchIn(flow),
        )
    }
}
