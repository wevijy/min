// SPDX-License-Identifier: Apache-2.0
package org.min.android.service

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import org.min.android.ui.chat.ChatMsg
import org.min.android.ui.chat.ChatPreview
import org.min.android.ui.nfc.CardSource
import uniffi.min_ffi.NodeEvent

/** TASK-581: the holder of the open requests for a conversation. */
class ContactRequestsTest {

    private val anna = "A0A0".repeat(12)
    private val misha = "b0b0".repeat(12)

    @Test
    fun a_request_comes_by_event_or_store_and_leaves_when_settled() {
        val requests = ContactRequests()
        requests.onEvent(NodeEvent.ContactRequest(anna))
        assertTrue("case of the event's hex", requests.isRequest(anna.lowercase()))

        requests.load { listOf(misha) }
        assertEquals(setOf(anna.lowercase(), misha), requests.peers.value)

        requests.settle(anna)
        assertFalse(requests.isRequest(anna))
        assertTrue(requests.isRequest(misha))
    }

    /**
     * Security review: another identity's requests do not survive the
     * switch — the set empties and is read from the new store.
     */
    @Test
    fun another_identity_starts_with_its_own_requests() {
        val requests = ContactRequests()
        requests.load { listOf(misha) }
        requests.reset()
        assertTrue(requests.peers.value.isEmpty())
        requests.load { listOf(anna) }
        assertEquals(setOf(anna.lowercase()), requests.peers.value)
    }

    @Test
    fun a_read_that_failed_is_tried_again_and_a_good_one_is_not() {
        val requests = ContactRequests()
        var reads = 0
        requests.load {
            reads++
            error("store locked")
        }
        requests.load {
            reads++
            listOf(misha)
        }
        requests.load {
            reads++
            listOf(anna)
        }
        assertEquals(2, reads)
        assertEquals(setOf(misha), requests.peers.value)
    }

    /**
     * TASK-619: a profile is kept for a contact or an open request, and
     * never for a stranger (TASK-593: what a stranger calls itself is not
     * written).
     */
    @Test
    fun a_profile_is_kept_for_a_contact_or_a_request_only() {
        val prefs = object : org.min.android.store.ContactPrefs {
            val map = HashMap<String, String>()
            override fun getString(key: String): String? = map[key]
            override fun putString(key: String, value: String) {
                map[key] = value
            }
            override fun remove(key: String) {
                map.remove(key)
            }
        }
        val contacts = org.min.android.store.ContactStore(prefs)
        val vera = "c0c0".repeat(12)
        contacts.addContact(anna.lowercase())
        org.min.android.di.AppContainer.requests.onEvent(NodeEvent.ContactRequest(misha))
        try {
            fun profile(peer: String) = NodeEvent.ProfileReceived(peer, "Имя", "", 1_000)
            assertTrue("a contact", keepPeerProfile(contacts, profile(anna.lowercase())))
            assertTrue("an open request", keepPeerProfile(contacts, profile(misha)))
            assertFalse("a stranger", keepPeerProfile(contacts, profile(vera)))
            assertEquals(null, contacts.cachedName(vera))
            contacts.setBlocked(anna.lowercase(), true)
            assertFalse(
                "a blocked contact",
                keepPeerProfile(contacts, NodeEvent.ProfileReceived(anna.lowercase(), "Другое", "", 2_000)),
            )
            assertEquals("Имя", contacts.cachedName(anna.lowercase()))
        } finally {
            org.min.android.di.AppContainer.requests.settle(misha)
        }
    }

    /**
     * AC (TASK-581): a request's chat stays out of Chats and shows under
     * "Want to add you" with the first thing it wrote; accepted, it is an
     * ordinary chat. A request that wrote nothing yet comes last, textless.
     */
    @Test
    fun a_request_is_kept_out_of_chats_until_accepted() {
        val vera = "c0c0".repeat(12)
        val chats = listOf(
            ChatPreview(anna.lowercase(), "Аня", "привет", 30, 0),
            ChatPreview(misha, "a1b2c3d4", "ещё", 20, 2),
        )
        val messages = mapOf(
            anna.lowercase() to listOf(ChatMsg("1", mine = false, text = "привет", timeMs = 30)),
            misha to listOf(
                ChatMsg("2", mine = false, text = "ещё", timeMs = 20),
                ChatMsg("3", mine = false, text = "здравствуйте, я по ссылке", timeMs = 10),
                ChatMsg("4", mine = true, text = "моё", timeMs = 5),
            ),
            vera to emptyList(),
        )
        val name = { h: String -> h.take(8) }

        val (kept, rows) = splitRequests(chats, messages, setOf(misha, vera), name)
        assertEquals(listOf(anna.lowercase()), kept.map { it.peerHashHex })
        assertEquals(
            listOf(
                RequestRow(misha, "b0b0b0b0", "здравствуйте, я по ссылке"),
                RequestRow(vera, "c0c0c0c0", ""),
            ),
            rows,
        )

        val (accepted, none) = splitRequests(chats, messages, emptySet(), name)
        assertEquals("accepted: the chat is back", 2, accepted.size)
        assertTrue(none.isEmpty())
    }

    /**
     * TASK-860: taking the card of whoever asked is the acceptance (the core
     * takes the mark off in `intro_card_import`), whatever carried the card.
     * Somebody else's request stays (control).
     */
    @Test
    fun taking_a_requesters_card_settles_its_request() {
        val prefs = object : org.min.android.store.ContactPrefs {
            val map = HashMap<String, String>()
            override fun getString(key: String): String? = map[key]
            override fun putString(key: String, value: String) {
                map[key] = value
            }
            override fun remove(key: String) {
                map.remove(key)
            }
        }
        val contacts = org.min.android.store.ContactStore(prefs)
        for (source in CardSource.entries) {
            val requests = ContactRequests()
            requests.onEvent(NodeEvent.ContactRequest(misha))
            requests.onEvent(NodeEvent.ContactRequest(anna))
            recordIntroducedContact(contacts, misha, source, requests)
            assertEquals("$source", setOf(anna.lowercase()), requests.peers.value)
        }
    }
}
