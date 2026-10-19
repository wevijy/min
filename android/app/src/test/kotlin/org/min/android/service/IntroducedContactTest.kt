// SPDX-License-Identifier: Apache-2.0
package org.min.android.service

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import org.min.android.addrHex
import org.min.android.channel.FoundChannel
import org.min.android.channel.visibleChannels
import org.min.android.store.ContactPrefs
import org.min.android.store.ContactStore
import org.min.android.ui.nfc.CardSource

/**
 * TASK-396 follow-up (security review of `4168b265`): how an imported card
 * reached us decides what it may write. The contact list feeds trust
 * elsewhere (the strangers filter of channel discovery), and a link —
 * pasted or opened as `min://intro` — can come from anyone, so it lands
 * on the list only after the user's explicit "Add to contacts". A camera
 * scan the user started and an NFC tap are in person: they add directly
 * and mark the contact verified (NFC since the decision 2026-10-19).
 */
class IntroducedContactTest {

    private class Prefs : ContactPrefs {
        val map = HashMap<String, String>()
        override fun getString(key: String): String? = map[key]
        override fun putString(key: String, value: String) {
            map[key] = value
        }
        override fun remove(key: String) {
            map.remove(key)
        }
    }

    private val bob = addrHex("b0")

    @Test
    fun a_link_import_does_not_reach_the_contact_list_without_the_confirm() {
        val store = ContactStore(Prefs())

        recordIntroducedContact(store, bob, CardSource.LINK)

        assertEquals(emptySet<String>(), store.contacts())
        assertFalse(store.isContact(bob))
        assertFalse(store.isVerified(bob))

        // The user's "Add to contacts" on the confirm.
        store.addContact(bob)
        assertTrue(store.isContact(bob))
        assertFalse("a link never verifies", store.isVerified(bob))
    }

    @Test
    fun a_camera_scan_adds_and_verifies() {
        val store = ContactStore(Prefs())

        assertTrue("verified flag changed", recordIntroducedContact(store, bob, CardSource.CAMERA))

        assertEquals(setOf(bob), store.contacts())
        assertTrue(store.isVerified(bob))
    }

    /** Decision 2026-10-19: a tap is in person, so it verifies like the camera. */
    @Test
    fun an_nfc_tap_adds_and_verifies() {
        val store = ContactStore(Prefs())

        assertTrue("verified flag changed", recordIntroducedContact(store, bob, CardSource.NFC))

        assertEquals(setOf(bob), store.contacts())
        assertTrue(store.isVerified(bob))
    }

    @Test
    fun a_link_import_reports_no_verified_change() {
        val store = ContactStore(Prefs())

        assertFalse(recordIntroducedContact(store, bob, CardSource.LINK))
        assertFalse(store.isVerified(bob))
    }

    /** The reader the review named: a link alone must not unhide the sender's channels. */
    @Test
    fun a_link_import_keeps_the_senders_channels_with_the_strangers() {
        val store = ContactStore(Prefs())
        val channel = FoundChannel(
            channelHex = addrHex("c1"),
            isPrivate = false,
            cardHashHex = "00".repeat(32),
            name = "news",
            introduced = false,
            heardAtMs = 0,
            hasCard = true,
            ownerLxmfHex = bob,
        )

        recordIntroducedContact(store, bob, CardSource.LINK)
        assertEquals(emptyList<FoundChannel>(), visibleChannels(listOf(channel), store::isContact, showStrangers = false))

        recordIntroducedContact(store, bob, CardSource.NFC)
        assertEquals(listOf(channel), visibleChannels(listOf(channel), store::isContact, showStrangers = false))
    }
}
