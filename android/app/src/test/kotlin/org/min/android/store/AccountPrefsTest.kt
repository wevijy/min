// SPDX-License-Identifier: Apache-2.0
package org.min.android.store

import android.app.Application
import android.content.Context
import androidx.test.core.app.ApplicationProvider
import java.lang.reflect.Modifier
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.min.android.MinApp
import org.min.android.addrHex
import org.min.android.diag.DiagExits
import org.min.android.diag.DiagJournal
import org.min.android.recovery.RecoverySession
import org.min.android.security.AppLockVault
import org.min.android.security.IdentityDek
import org.min.android.service.FileDoneNotice
import org.min.android.service.MinNotifications
import org.min.android.service.NotificationContent
import org.min.android.ui.components.AvatarColor
import org.min.android.ui.onboarding.PhraseCheckFlag
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import uniffi.min_ffi.Attachment
import uniffi.min_ffi.NodeEvent

/**
 * TASK-732: the split of `min_prefs` into the account's keys and the
 * phone's. The account's are found by writing through every store that
 * keeps the account's data; the phone's are the named keys of the rest.
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35], application = Application::class)
class AccountPrefsTest {

    private val app = ApplicationProvider.getApplicationContext<Application>()

    /** Every key a store writes, as the prefs file would list it. */
    private class KeyedPrefs : ContactPrefs {
        val map = HashMap<String, String>()
        override fun getString(key: String): String? = map[key]
        override fun putString(key: String, value: String) {
            map[key] = value
        }
        override fun remove(key: String) {
            map.remove(key)
        }
        override fun keys(): Set<String> = map.keys.toSet()
    }

    @Test
    fun every_key_the_account_stores_write_is_the_accounts() {
        val peer = addrHex("b2")
        val gid = addrHex("f6")
        val prefs = KeyedPrefs()
        ContactStore(prefs).apply {
            addContact(peer)
            setName(peer, "Bob")
            setCachedName(peer, "bob")
            setCachedStatus(peer, "here")
            setVerified(peer, true)
            setTtlSeconds(peer, 60)
            setMuted(peer, true)
            setBlocked(peer, true)
            setPeerAvatar(peer, byteArrayOf(1))
            setPeerNoForward(peer, true)
            setPeerNoScreenshot(peer, true)
            setUnverifiedAck(peer, true)
        }
        GroupStore(prefs).apply {
            setName(gid, "Friends")
            setRole(gid, GroupRole.Admin)
            addKnownMember(gid, peer)
            addPendingCreateName("Later", 1_000)
        }
        ProfileStore(prefs).apply {
            setStatusText("Me", "here")
            setAvatarHueOverride("Me", 10)
            setAvatarColor("Me", AvatarColor(10, 50, 50))
            setAvatarPhoto("Me", byteArrayOf(1))
        }
        ChatPinStore(prefs).setPinned("d:$peer", true)
        ChatMuteStore(prefs).setMuted(gid, true)
        ChannelHideStore(prefs).setHidden(gid, true)
        MinNotifications.ensureChannels(app)
        FileDoneNotice(app, 1, { NotificationContent.NAME }, { false }, { false }, prefs) { it }
            .onEvent(offer(peer), backgrounded = false)
        // TASK-773: the profile's tag secret is the phone's (the test below names it).
        val written = prefs.keys() - MinApp.KEY_PROFILE_TAG_SECRET
        // The plain prefs: the phrase check owed.
        val plain = app.getSharedPreferences(MinApp.PREFS, Context.MODE_PRIVATE)
        PhraseCheckFlag(plain).pending = true
        val all = written + plain.all.keys

        assertTrue("control: the stores wrote ${all.size} keys", all.size >= 20)
        assertEquals("keys the stores write that are not the account's", emptySet<String>(), all.filterNot(AccountPrefs::isAccountKey).toSet())
    }

    @Test
    fun the_phones_keys_are_not_the_accounts() {
        val phone = constants(MinApp::class.java, "KEY_") +
            constants(InterfaceStore::class.java, "KEY_") +
            constants(FileLimitsStore::class.java, "KEY_") +
            constants(AppLockVault::class.java, "KEY_") +
            constants(DiagJournal::class.java, "KEY_") +
            constants(DiagExits::class.java, "KEY_") +
            constants(RecoverySession::class.java, "KEY_") +
            constants(IdentityDek::class.java, "PREF_DEK_") +
            // PropagationNodeStore: the delivery nodes this phone heard.
            KeyedPrefs().also { PropagationNodeStore(it).record(addrHex("9a"), "relay", 0, true, 1_000) }.keys()

        assertTrue("control: ${phone.size} keys of the phone", phone.size >= 50)
        assertEquals("keys of the phone taken for the account's", emptyList<String>(), phone.filter(AccountPrefs::isAccountKey))
    }

    /** The string constants of [owner] (its companion's included) whose names start with [prefix]. */
    private fun constants(owner: Class<*>, prefix: String): List<String> =
        owner.declaredFields
            .filter { Modifier.isStatic(it.modifiers) && it.type == String::class.java && it.name.startsWith(prefix) }
            .map { it.isAccessible = true; it.get(null) as String }
            .also { assertTrue("control: ${owner.simpleName} has $prefix constants", it.isNotEmpty()) }

    private fun offer(peer: String) = NodeEvent.LxmfReceived(
        sourceHashHex = peer,
        timestampUnix = 1.0e9,
        title = "",
        content = "",
        verified = true,
        replyQuote = null,
        replyTo = null,
        image = null,
        files = emptyList<Attachment>(),
        resourceRhashHex = null,
        viaRelay = false,
        fileIdHex = addrHex("0f"),
        fileName = "a.txt",
        voice = false,
        receivedAtMs = 0L,
        attachmentsDropped = 0u,
    )
}
