// SPDX-License-Identifier: Apache-2.0
package org.min.android.service

import android.app.Application
import androidx.test.core.app.ApplicationProvider
import org.junit.Assert.assertEquals
import org.junit.Test
import org.junit.runner.RunWith
import org.min.android.chatDeepLink
import org.min.android.store.ContactPrefs
import org.min.android.store.ContactStore
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config

/**
 * TASK-441, phone round 2026-10-21: a contact added by NFC has no alias, only
 * the card's name ([ContactStore.cachedName]). The chat list showed that name,
 * while the missed notification and the chat its tap opened showed the
 * address prefix ("43…").
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35], application = Application::class)
class MissedNameTest {

    private class MapPrefs : ContactPrefs {
        val map = HashMap<String, String>()
        override fun getString(key: String): String? = map[key]
        override fun putString(key: String, value: String) {
            map[key] = value
        }
        override fun remove(key: String) {
            map.remove(key)
        }
    }

    private val ctx = ApplicationProvider.getApplicationContext<Application>()
    private val hash = "43a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f607"

    /** As [org.min.android.service.ContactActions.addIntroducedChat] and the NFC import leave it. */
    private fun nfcContact(): ContactStore = ContactStore(MapPrefs()).apply {
        addContact(hash)
        setVerified(hash, true)
        setCachedName(hash, "Anna")
    }

    private fun title(contacts: ContactStore): String =
        MissedNotificationText.render(
            ctx,
            NotificationContent.NAME,
            false,
            listOf(MissedChat(hash, 1, null)),
        ) { MissedSource.nameOf(it, contacts, { null }, { null }) }.title

    @Test
    fun a_contact_without_an_alias_is_named_by_its_card_in_the_notification() {
        assertEquals("Anna", title(nfcContact()))
    }

    @Test
    fun the_notification_tap_opens_the_chat_under_the_same_name() {
        assertEquals(hash to "Anna", chatDeepLink(hash, nfcContact()))
    }

    /** Control: the alias still wins over the card's name. */
    @Test
    fun the_alias_wins_over_the_card_name() {
        val contacts = nfcContact().apply { setName(hash, "Mom") }
        assertEquals("Mom", title(contacts))
        assertEquals(hash to "Mom", chatDeepLink(hash, contacts))
    }

    /**
     * An address that is not a contact, whose announce calls it "Mom": its
     * name is the sender's own claim, and the shade (the lock screen too)
     * and the chat a tap opens show the prefix, not the claim.
     */
    @Test
    fun a_stranger_named_by_its_announce_shows_its_prefix() {
        val contacts = ContactStore(MapPrefs()).apply { setCachedName(hash, "Mom") }
        assertEquals("43a1b2c3", title(contacts))
        assertEquals(hash to "43a1b2c3", chatDeepLink(hash, contacts))
    }

    /** Control: nothing known about the address — the prefix, as before. */
    @Test
    fun an_unknown_address_shows_its_prefix() {
        val contacts = ContactStore(MapPrefs())
        assertEquals("43a1b2c3", title(contacts))
        assertEquals(hash to "43a1b2c3", chatDeepLink(hash, contacts))
    }
}
