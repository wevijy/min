// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.nearby

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import org.min.android.service.NearbyPeer
import org.min.android.service.NodeUiState
import org.min.android.service.peerLinkKey
import org.min.android.ui.chat.ChatPreview
import uniffi.min_ffi.PeerLink

/**
 * TASK-396: the Nearby tab splits the heard peers into contacts ("Message")
 * and "Not in contacts" ("Add"), and the Contacts pane lists the durable
 * contacts with where they are, searchable by name.
 */
class NearbyModelTest {

    private val anna = "a0a0".repeat(12)
    private val misha = "b0b0".repeat(12)
    private val pixel = "c0c0".repeat(12)
    private val vera = "d0d0".repeat(12)
    private val blockedPeer = "e0e0".repeat(12)

    /**
     * TASK-593: contacts next to the phone by name, everyone else only as
     * "there are others" (TASK-861) — any Wi-Fi or Bluetooth link no contact was found on. A TCP
     * node is not a device in the room, and a blocked contact is not listed.
     */
    @Test
    fun contacts_nearby_by_name_and_strangers_as_a_count() {
        val annaBle = "ble://" + "01".repeat(16)
        val mishaWifi = "udp://[fe80::2%3]:4242"
        val links = setOf(
            annaBle,
            mishaWifi,
            "ble://" + "02".repeat(16),
            "udp://[fe80::9%3]:4242",
            "tcp://192.0.2.1:4242",
        )
        val nearby = listOf(
            NearbyPeer(misha, "Миша", listOf(PeerLink.WIFI), setOf(peerLinkKey(mishaWifi))),
            NearbyPeer(anna, "Аня", listOf(PeerLink.BLE), setOf(peerLinkKey(annaBle))),
            NearbyPeer(blockedPeer, "Кто-то", listOf(PeerLink.BLE)),
        )

        val split = splitNearby(nearby, setOf(anna, misha, blockedPeer), setOf(blockedPeer), links)

        assertEquals(listOf("Аня", "Миша"), split.contacts.map { it.name })
        assertTrue("two radio links carry no contact", split.strangers)
        val known = setOf(annaBle, mishaWifi, "tcp://192.0.2.1:4242")
        val none = splitNearby(nearby, setOf(anna, misha, blockedPeer), setOf(blockedPeer), known)
        assertFalse("every radio link is a contact's", none.strangers)
    }

    /** On a phone the chat list showed the contact's photo, Contacts a letter. */
    @Test
    fun a_contact_row_carries_the_photo_the_chat_list_shows() {
        val photo = byteArrayOf(1)
        val rows = NodeUiState(contacts = setOf(anna, vera), peerAvatars = mapOf(anna to photo)).contactRows()
        assertEquals(mapOf(anna to photo, vera to null), rows.associate { it.hash to it.photo })
    }

    @Test
    fun contacts_are_alphabetical_with_presence_and_without_the_blocked() {
        val rows = contactRows(
            contacts = setOf(vera, misha, anna, blockedPeer),
            blocked = setOf(blockedPeer),
            nearby = listOf(NearbyPeer(misha, "Миша", listOf(PeerLink.BLE))),
            far = emptySet(),
            chats = listOf(
                ChatPreview(vera, "Вера, работа", "", 1_700_000_000_000L, 0),
                ChatPreview(anna, "Аня", "", 0L, 0),
            ),
            query = "",
        )

        assertEquals(listOf("Аня", "Вера, работа", "Миша"), rows.map { it.name })
        assertEquals(
            listOf(Presence.Away(0L), Presence.Away(1_700_000_000_000L), Presence.Near(listOf(PeerLink.BLE))),
            rows.map { it.presence },
        )
    }

    /** TASK-410: a contact heard only through the network is online, not nearby. */
    @Test
    fun a_contact_heard_through_a_node_is_far_and_a_neighbour_stays_near() {
        val rows = contactRows(
            contacts = setOf(anna, misha, vera),
            blocked = emptySet(),
            nearby = listOf(NearbyPeer(misha, "Миша", listOf(PeerLink.WIFI))),
            far = setOf(anna, misha),
            chats = listOf(ChatPreview(anna, "Аня", "", 0L, 0), ChatPreview(vera, "Вера", "", 5L, 0)),
            query = "",
        )
        assertEquals(
            listOf(Presence.Far, Presence.Away(5L), Presence.Near(listOf(PeerLink.WIFI))),
            rows.map { it.presence },
        )
    }

    @Test
    fun the_chat_header_reads_the_same_presence_as_the_contacts_pane() {
        val nearby = listOf(NearbyPeer(misha, "Миша", listOf(PeerLink.BLE)))
        assertEquals(Presence.Far, presenceOf(anna, nearby, far = setOf(anna), lastMs = 0L))
        assertEquals(Presence.Near(listOf(PeerLink.BLE)), presenceOf(misha, nearby, far = setOf(misha), lastMs = 0L))
        assertEquals(Presence.Away(7L), presenceOf(vera, nearby, far = setOf(anna), lastMs = 7L))
    }

    @Test
    fun a_contact_with_no_row_and_no_announce_shows_its_address_prefix() {
        val rows = contactRows(setOf(vera), emptySet(), emptyList(), emptySet(), emptyList(), query = "")
        assertEquals(listOf(vera.take(8)), rows.map { it.name })
    }

    @Test
    fun search_matches_any_part_of_the_name_ignoring_case() {
        val rows = contactRows(
            contacts = setOf(anna, vera),
            blocked = emptySet(),
            nearby = emptyList(),
            far = emptySet(),
            chats = listOf(ChatPreview(anna, "Аня", "", 0L, 0), ChatPreview(vera, "Вера, работа", "", 0L, 0)),
            query = "  РАБ ",
        )
        assertEquals(listOf("Вера, работа"), rows.map { it.name })
    }

    @Test
    fun the_short_id_is_three_groups_of_four() {
        assertEquals("a3f9 1c27 8e40", shortId("a3f91c278e40" + "0".repeat(36)))
    }
}
